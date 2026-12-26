//! Validation of a value against a schema: types, required fields, value
//! constraints, list uniqueness and the shape of embedded resources.
//!
//! This is the whole schema validation of a custom resource except its
//! `x-kubernetes-validations` rules. Built-in types carry no constraints in
//! their tables; for them it checks structure only.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use regex_lite::{Regex, RegexBuilder};
use serde_json::{Map, Value};

use super::format::{declared_type, format_accepts, known_format};
use super::typed::{is_quantity, whole};
use super::{Correlated, Kind, ListType, Schema, Tables};
use crate::gofmt::{self, FloatStyle};
use crate::meta::object_meta::validate_object_meta;
use crate::meta::validation::{is_dns1035_label, is_dns1123_label, name_is_path_segment};
use crate::quantity::Quantity;
use crate::status::field::{BadValue, Error, ErrorList, Path};
use crate::time::{MicroTime, Time};

/// Validates `value` against `schema`. Errors are located below `path`, the
/// path of the value itself (empty for a whole object).
///
/// With `is_resource_root` the value is checked as a resource: `apiVersion`
/// and `kind` are required and well-formed and `metadata` is object
/// metadata, as for every embedded resource inside it.
#[must_use]
pub fn validate(
    value: &Value,
    schema: Schema<'_>,
    path: &Path,
    is_resource_root: bool,
) -> ErrorList {
    let mut validator = Validator::new(path, Parts::ALL);
    validator.check(value, schema, "", is_resource_root, None);
    validator.errors
}

/// Validates the types, required fields and value constraints of an updated value.
/// What `old` correlates and the update leaves unchanged is not refused; `None` when
/// the value has no old one. List uniqueness and embedded resources are not part of it:
/// [`validate_lists`] and [`validate_resources`] check those.
#[must_use]
pub fn validate_update(
    value: &Value,
    schema: Schema<'_>,
    path: &Path,
    old: Option<&Correlated<'_>>,
) -> ErrorList {
    let mut validator = Validator::new(path, Parts::VALUES);
    validator.check(value, schema, "", false, old);
    validator.errors
}

/// The repeated elements of the lists that declare themselves a set or a map.
#[must_use]
pub fn validate_lists(value: &Value, schema: Schema<'_>, path: &Path) -> ErrorList {
    let mut validator = Validator::new(path, Parts::LISTS);
    validator.walk(value, schema, "", false);
    validator.errors
}

/// The shape of the embedded resources, and with `is_resource_root` of `value` itself.
#[must_use]
pub fn validate_resources(
    value: &Value,
    schema: Schema<'_>,
    path: &Path,
    is_resource_root: bool,
) -> ErrorList {
    let mut validator = Validator::new(path, Parts::RESOURCES);
    validator.walk(value, schema, "", is_resource_root);
    validator.errors
}

/// What is checked besides the values themselves.
#[derive(Clone, Copy)]
struct Parts {
    lists: bool,
    resources: bool,
}

impl Parts {
    const ALL: Self = Self {
        lists: true,
        resources: true,
    };
    const VALUES: Self = Self {
        lists: false,
        resources: false,
    };
    const LISTS: Self = Self {
        lists: true,
        resources: false,
    };
    const RESOURCES: Self = Self {
        lists: false,
        resources: true,
    };
}

struct Validator<'p> {
    base: &'p Path,
    parts: Parts,
    errors: ErrorList,
    /// How many checks the value came to and passed, counted as upstream counts them:
    /// of alternatives that all fail, the one with the most is the one reported.
    matches: usize,
}

fn join(name: &str, key: &str) -> String {
    if name.is_empty() {
        key.to_owned()
    } else {
        format!("{name}.{key}")
    }
}

fn json_type(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.as_i64().is_some() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// A number as Go decodes it: an integer if it is written as one and fits.
#[derive(Clone, Copy)]
struct Number {
    integer: Option<i64>,
    float: f64,
}

impl Number {
    fn of(value: &Value) -> Option<Self> {
        let float = value.as_f64()?;
        let integer = value.as_i64();
        Some(Self { integer, float })
    }

    fn from_float(float: f64) -> Self {
        let integer = None;
        Self { integer, float }
    }

    fn compare(self, other: f64) -> Ordering {
        match (self.integer, integral(other)) {
            (Some(integer), Some(other)) => integer.cmp(&other),
            // Both zeros are the same.
            _ => (self.float + 0.0).total_cmp(&(other + 0.0)),
        }
    }

    fn is_multiple_of(self, factor: f64) -> bool {
        match (self.integer, integral(factor)) {
            (Some(integer), Some(factor)) => integer % factor == 0,
            _ if factor < 1.0 => is_json_integer(1.0 / factor * self.float),
            _ => is_json_integer(self.float / factor),
        }
    }

    /// Whether the type and format that the schema declares can hold the number.
    fn fits(self, kind: Kind, format: Option<&str>) -> bool {
        let integer = self.integer.or_else(|| integral(self.float));
        match (kind, format) {
            (Kind::Int32, _) => integer.is_some_and(|n| i32::try_from(n).is_ok()),
            (Kind::Int64, _) => integer.is_some(),
            #[expect(clippy::cast_possible_truncation, reason = "an overflow is infinite")]
            (Kind::Double, Some("float")) => (self.float as f32).is_finite(),
            _ => true,
        }
    }
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "guarded by the range check"
)]
fn integral(n: f64) -> Option<i64> {
    const LIMIT: f64 = 9_223_372_036_854_775_808.0;
    (n.fract() == 0.0 && (-LIMIT..LIMIT).contains(&n)).then_some(n as i64)
}

/// Whether a float stands for an integer: it is one, or next to one, among those that
/// floats tell apart.
fn is_json_integer(n: f64) -> bool {
    const LARGEST: f64 = 9_007_199_254_740_991.0;
    let rounded = n.round();
    n.abs() <= LARGEST && (n - rounded).abs() <= 1e-9 * rounded.abs()
}

fn is_integer(value: &Value) -> bool {
    Number::of(value).is_some_and(|n| n.integer.is_some() || whole(n.float).is_some())
}

/// Whether a value is one that an enumeration allows. `1` and `1.0` are the same.
fn is_same(value: &Value, allowed: &Value) -> bool {
    value == allowed
        || Number::of(value)
            .zip(Number::of(allowed))
            .is_some_and(|(value, allowed)| match allowed.integer {
                Some(integer) if value.integer.is_some() => value.integer == Some(integer),
                _ => value.compare(allowed.float).is_eq(),
            })
}

/// The JSON types a kind accepts, as the schema would name them, and whether
/// `value` is one of them.
fn expected_type(kind: Kind, value: &Value) -> Option<(&'static str, bool)> {
    Some(match kind {
        Kind::Bool => ("boolean", value.is_boolean()),
        Kind::Int32 | Kind::Int64 => ("integer", is_integer(value)),
        Kind::Double => ("number", value.is_number()),
        Kind::String | Kind::Bytes | Kind::Time | Kind::MicroTime => ("string", value.is_string()),
        // A string that is no quantity is refused for its format.
        Kind::Quantity => ("string", value.is_string() || is_quantity(value)),
        Kind::IntOrString => ("integer,string", is_integer(value) || value.is_string()),
        Kind::Struct | Kind::Map | Kind::RawExtension => ("object", value.is_object()),
        Kind::List => ("array", value.is_array()),
        Kind::Untyped
        | Kind::Any
        | Kind::SchemaOrBool
        | Kind::SchemaOrArray
        | Kind::SchemaOrStringArray => return None,
    })
}

/// What a value is not, and what it is instead, if it is of the wrong type.
fn type_mismatch<'s>(
    kind: Kind,
    format: Option<&'s str>,
    value: &Value,
) -> Option<(&'s str, &'static str)> {
    let expected = expected_type(kind, value);
    if expected.is_some_and(|(_, accepted)| accepted) {
        return None;
    }
    // A format is named in place of the type, and what the value is by its own format.
    let own_format = match value {
        Value::Number(n) if n.as_i64().is_some() => Some("int64"),
        Value::Number(_) => Some("float64"),
        Value::Bool(_) | Value::Object(_) => Some(""),
        _ => None,
    };
    match (format.zip(own_format), expected) {
        (Some(mismatch), _) => Some(mismatch),
        (None, Some((ty, _))) => Some((ty, json_type(value))),
        (None, None) => None,
    }
}

fn number_text(n: f64) -> String {
    integral(n)
        .filter(|_| n.abs() < 9e15)
        .map_or_else(|| gofmt::float(n, FloatStyle::Print), |n| n.to_string())
}

fn count(len: usize) -> i64 {
    i64::try_from(len).unwrap_or(i64::MAX)
}

fn size(limit: i64) -> usize {
    usize::try_from(limit).unwrap_or(0)
}

impl<'p> Validator<'p> {
    fn new(base: &'p Path, parts: Parts) -> Self {
        Self {
            base,
            parts,
            errors: ErrorList::new(),
            matches: 0,
        }
    }

    fn at(&self, name: &str) -> Path {
        if name.is_empty() {
            self.base.clone()
        } else {
            self.base.child(name)
        }
    }

    fn invalid(&mut self, name: &str, value: impl Into<BadValue>, what: &str) {
        self.errors.push(Error::invalid(
            &self.at(name),
            value,
            format!("{name} in body {what}"),
        ));
    }

    fn wrong_type(&mut self, name: &str, value: impl Into<BadValue>, ty: &str, got: &str) {
        let detail = format!("{name} in body must be of type {ty}: {}", gofmt::quote(got));
        self.errors
            .push(Error::type_invalid(&self.at(name), value, detail));
    }

    /// A byte field that is not base64. Its text is not repeated: it may be a secret
    /// written where its encoding belongs.
    fn not_base64(&mut self, name: &str) {
        let detail = format!("{name} in body must be of type byte: invalid base64");
        self.errors
            .push(Error::type_invalid(&self.at(name), "", detail));
    }

    fn alternative(&self, value: &Value, schema: Schema<'_>, name: &str) -> Self {
        let mut nested = Validator::new(self.base, self.parts);
        nested.check(value, schema, name, false, None);
        nested
    }

    fn merge(&mut self, other: Self) {
        self.errors.append(other.errors);
        self.matches += other.matches;
    }

    /// Checks a value and what it holds. All of it is accepted if `old` says that it is
    /// unchanged.
    fn check(
        &mut self,
        value: &Value,
        schema: Schema<'_>,
        name: &str,
        resource: bool,
        old: Option<&Correlated<'_>>,
    ) {
        if self.errors.is_full() {
            return;
        }
        let before = self.errors.len();
        self.check_changed(value, schema, name, resource, old);
        let v = schema.validation();
        if v.any_of().len() + v.one_of().len() + v.all_of().len() > 0 {
            // A clause may demand what the schema around it does.
            self.errors.drop_repeated(before);
        }
        if self.errors.len() > before && old.is_some_and(Correlated::unchanged) {
            self.errors.truncate(before);
        }
    }

    /// Visits everything a value holds for the parts that are not about single values.
    fn walk(&mut self, value: &Value, schema: Schema<'_>, name: &str, resource: bool) {
        if self.errors.is_full() {
            return;
        }
        match value {
            Value::Array(items) => {
                if self.parts.lists && schema.list_type_declared() {
                    self.list_uniqueness(items, schema, name);
                }
                if let Some(item) = schema.items() {
                    for (i, element) in items.iter().enumerate() {
                        self.walk(element, item, &format!("{name}[{i}]"), false);
                    }
                }
            }
            Value::Object(object) => {
                if self.parts.resources && (resource || schema.embedded_resource()) {
                    self.embedded_resource(object, name, schema.embedded_resource());
                }
                for (key, child) in object {
                    if let Some(child_schema) = schema.child(key) {
                        self.walk(child, child_schema, &join(name, key), false);
                    }
                }
            }
            _ => {}
        }
    }

    fn check_changed(
        &mut self,
        value: &Value,
        schema: Schema<'_>,
        name: &str,
        resource: bool,
        old: Option<&Correlated<'_>>,
    ) {
        let kind = schema.kind();
        if value.is_null() {
            // The zero time is written as null.
            let allowed =
                schema.nullable() || matches!(kind, Kind::Untyped | Kind::Time | Kind::MicroTime);
            match expected_type(kind, value).filter(|_| !allowed) {
                Some((ty, _)) => self.wrong_type(name, "null", ty, "null"),
                None => self.matches += 1,
            }
            self.enumeration(value, schema, name);
            return;
        }
        let v = schema.validation();
        let format = v
            .format()
            .filter(|format| known_format(declared_type(kind), format));
        // What every value has checked: its enumeration, its clauses (which count twice) and
        // itself.
        self.matches += 4;
        let typed = format.is_some() || expected_type(kind, value).is_some();
        self.matches += usize::from(typed);
        if let Some((ty, got)) = type_mismatch(kind, format, value) {
            self.wrong_type(name, got, ty, got);
        } else {
            self.matches += usize::from(typed);
        }
        self.junctors(value, schema, name);
        match value {
            Value::String(text) => {
                self.matches += 1 + usize::from(format.is_some());
                self.length_and_pattern(text, schema, name);
                self.string_format(text, kind, format, name);
            }
            Value::Number(_) => {
                self.matches += 2;
                self.number(value, schema, format, name);
            }
            Value::Array(items) => {
                self.matches += 2;
                if self.parts.lists && schema.list_type_declared() {
                    self.list_uniqueness(items, schema, name);
                }
                if let Some(item) = schema.items() {
                    for (i, element) in items.iter().enumerate() {
                        let old = old.and_then(|old| old.index(i));
                        self.check(element, item, &format!("{name}[{i}]"), false, old.as_ref());
                    }
                }
                let length = count(items.len());
                if let Some(min) = v.min_items().filter(|min| length < *min) {
                    self.errors
                        .push(Error::too_few(&self.at(name), items.len(), size(min)));
                }
                if let Some(max) = v.max_items().filter(|max| length > *max) {
                    self.errors
                        .push(Error::too_many(&self.at(name), items.len(), size(max)));
                }
                if v.unique_items() && !duplicates(items.iter()).is_empty() {
                    self.invalid(name, "", "shouldn't contain duplicates");
                }
            }
            _ => {}
        }
        self.enumeration(value, schema, name);
        let Value::Object(object) = value else {
            return;
        };
        self.matches += 1;
        let length = count(object.len());
        if let Some(min) = v.min_properties().filter(|min| length < *min) {
            self.errors
                .push(Error::too_few(&self.at(name), object.len(), size(min)));
        }
        if let Some(max) = v.max_properties().filter(|max| length > *max) {
            self.errors
                .push(Error::too_many(&self.at(name), object.len(), size(max)));
        }
        if self.parts.resources && (resource || schema.embedded_resource()) {
            self.embedded_resource(object, name, schema.embedded_resource());
        }
        for (key, child) in object {
            if let Some(child_schema) = schema.child(key) {
                // Both objects are converted to the version of the request, so a change of
                // these does not show.
                let shown = !name.is_empty() || !matches!(key.as_str(), "apiVersion" | "kind");
                let old = old.filter(|_| shown).and_then(|old| old.key(key));
                self.check(child, child_schema, &join(name, key), false, old.as_ref());
            }
        }
        for required in schema.required() {
            if !object.contains_key(required) {
                self.errors
                    .push(Error::required(&self.at(&join(name, required)), ""));
            }
        }
    }

    fn enumeration(&mut self, value: &Value, schema: Schema<'_>, name: &str) {
        // Reading a long list of values anew for every value is for those not found so.
        let mut listed = schema.validation().enumeration().peekable();
        if listed.peek().is_none() {
            return;
        }
        let text = value.to_string();
        if !value.is_null() && listed.any(|allowed| allowed == text) {
            return;
        }
        let allowed: Vec<Value> = schema
            .validation()
            .enumeration()
            .filter_map(|text| serde_json::from_str(text).ok())
            .collect();
        // Null is not enumerable, listed or not.
        let found = !value.is_null() && allowed.iter().any(|allowed| is_same(value, allowed));
        if !allowed.is_empty() && !found {
            let texts: Vec<String> = allowed
                .iter()
                .map(|a| a.as_str().map_or_else(|| a.to_string(), str::to_owned))
                .collect();
            let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
            self.errors
                .push(Error::not_supported(&self.at(name), value, &texts));
        }
    }

    /// The first of the limits on a text that it breaks.
    fn length_and_pattern(&mut self, text: &str, schema: Schema<'_>, name: &str) {
        let v = schema.validation();
        let length = count(text.chars().count());
        if let Some(max) = v.max_length().filter(|max| length > *max) {
            self.errors.push(Error::too_long(&self.at(name), size(max)));
        } else if let Some(min) = v.min_length().filter(|min| length < *min) {
            self.errors
                .push(Error::too_short(&self.at(name), size(min)));
        } else if let Some(pattern) = v.pattern() {
            match compiled_pattern(pattern) {
                Ok(regex) if regex.is_match(text) => {}
                Ok(_) => self.invalid(name, text, &format!("should match '{pattern}'")),
                Err(error) => self.invalid(
                    name,
                    text,
                    &format!("should match '{pattern}, but pattern is invalid: {error}'"),
                ),
            }
        }
    }

    fn string_format(&mut self, text: &str, kind: Kind, format: Option<&str>, name: &str) {
        let (well_formed, format) = match (kind, format) {
            (_, Some(format)) => (format_accepts(format, text), format),
            (Kind::Bytes, None) => (is_base64(text), "byte"),
            (Kind::Time, None) => (text.parse::<Time>().is_ok(), "date-time"),
            (Kind::MicroTime, None) => (text.parse::<MicroTime>().is_ok(), "date-time"),
            (Kind::Quantity, None) => (text.parse::<Quantity>().is_ok(), "quantity"),
            _ => return,
        };
        if well_formed {
            return;
        }
        if format == "byte" {
            self.not_base64(name);
        } else {
            self.wrong_type(name, text, format, text);
        }
    }

    fn number(&mut self, value: &Value, schema: Schema<'_>, format: Option<&str>, name: &str) {
        let Some(n) = Number::of(value) else { return };
        let (v, kind) = (schema.validation(), schema.kind());
        self.range(n, "Checked", kind, format, name);
        if let Some(factor) = v.multiple_of() {
            self.range(Number::from_float(factor), "MultipleOf", kind, format, name);
            if factor <= 0.0 {
                let detail = format!(
                    "factor MultipleOf declared for {name} must be positive: {}",
                    number_text(factor)
                );
                self.errors
                    .push(Error::invalid(&self.at(name), factor, detail));
            } else if !n.is_multiple_of(factor) {
                let what = format!("should be a multiple of {}", number_text(factor));
                self.invalid(name, value, &what);
            }
        }
        if let Some((min, exclusive)) = v.minimum() {
            self.range(
                Number::from_float(min),
                "Minimum boundary",
                kind,
                format,
                name,
            );
            let relation = match n.compare(min) {
                Ordering::Less | Ordering::Equal if exclusive => "greater than",
                Ordering::Less => "greater than or equal to",
                _ => "",
            };
            if !relation.is_empty() {
                let what = format!("should be {relation} {}", number_text(min));
                self.invalid(name, value, &what);
            }
        }
        if let Some((max, exclusive)) = v.maximum() {
            self.range(
                Number::from_float(max),
                "Maximum boundary",
                kind,
                format,
                name,
            );
            let relation = match n.compare(max) {
                Ordering::Greater | Ordering::Equal if exclusive => "less than",
                Ordering::Greater => "less than or equal to",
                _ => "",
            };
            if !relation.is_empty() {
                let what = format!("should be {relation} {}", number_text(max));
                self.invalid(name, value, &what);
            }
        }
    }

    /// Reports a number of the value or of the schema that the declared type cannot hold.
    fn range(&mut self, n: Number, what: &str, kind: Kind, format: Option<&str>, name: &str) {
        if n.fits(kind, format) {
            return;
        }
        let ty = declared_type(kind);
        let detail = match format {
            Some(format) => {
                format!("{what} value must be of type {ty} with format {format} in {name}")
            }
            None => format!("{what} value must be of type {ty} (default format) in {name}"),
        };
        self.errors.push(Error::invalid(self.base, "", detail));
    }

    /// `allOf`, `anyOf`, `oneOf` and `not`. Their own errors are located at
    /// the base path and name the failing field in the message.
    fn junctors(&mut self, value: &Value, schema: Schema<'_>, name: &str) {
        let v = schema.validation();
        let quoted = gofmt::quote(name);
        let fail = |this: &mut Self, what: &str| {
            this.errors
                .push(Error::invalid(this.base, "", format!("{quoted} {what}")));
        };
        let closer = |found: &Self, closest: Option<&Self>| {
            closest.is_none_or(|closest| found.matches > closest.matches)
        };

        let mut closest = None;
        for clause in v.any_of() {
            let found = self.alternative(value, clause, name);
            if found.errors.is_empty() {
                closest = Some(found);
                break;
            }
            if closer(&found, closest.as_ref()) {
                closest = Some(found);
            }
        }
        if let Some(closest) = closest {
            if !closest.errors.is_empty() {
                fail(self, "must validate at least one schema (anyOf)");
            }
            self.merge(closest);
        }

        let mut valid = 0;
        let mut closest = None;
        for clause in v.one_of() {
            let found = self.alternative(value, clause, name);
            let passed = found.errors.is_empty();
            if valid == 0 && (passed || closer(&found, closest.as_ref())) {
                closest = Some(found);
            }
            valid += usize::from(passed);
        }
        if let Some(closest) = closest {
            let what = "must validate one and only one schema (oneOf)";
            match valid {
                0 => {
                    fail(self, &format!("{what}. Found none valid"));
                    self.merge(closest);
                }
                1 => self.merge(closest),
                n => fail(self, &format!("{what}. Found {n} valid alternatives")),
            }
        }

        let clauses = v.all_of();
        let count = clauses.len();
        let mut valid = 0;
        for clause in clauses {
            let found = self.alternative(value, clause, name);
            valid += usize::from(found.errors.is_empty());
            self.merge(found);
        }
        if valid < count {
            let none = if valid == 0 { ". None validated" } else { "" };
            fail(
                self,
                &format!("must validate all the schemas (allOf){none}"),
            );
        }

        if let Some(clause) = v.none_of()
            && self.alternative(value, clause, name).errors.is_empty()
        {
            fail(self, "must not validate the schema (not)");
        }
    }

    fn list_uniqueness(&mut self, items: &[Value], schema: Schema<'_>, name: &str) {
        match schema.list_type() {
            ListType::Atomic => {}
            ListType::Set => {
                for i in duplicates(items.iter()) {
                    let at = self.at(&format!("{name}[{i}]"));
                    self.errors.push(Error::duplicate(&at, &items[i]));
                }
            }
            ListType::Map => {
                if let Some(i) = items.iter().position(|x| !x.is_null() && !x.is_object()) {
                    let at = self.at(&format!("{name}[{i}]"));
                    let detail = "must be an object for an array of list-type map";
                    self.errors.push(Error::invalid(&at, &items[i], detail));
                    return;
                }
                let keys: Vec<Value> = items
                    .iter()
                    .map(|item| {
                        let mut key = Map::new();
                        for field in schema.list_map_keys() {
                            if let Some(part) = item.get(field) {
                                key.insert(field.to_owned(), part.clone());
                            }
                        }
                        Value::Object(key)
                    })
                    .collect();
                for i in duplicates(keys.iter()) {
                    let at = self.at(&format!("{name}[{i}]"));
                    self.errors.push(Error::duplicate(&at, &keys[i]));
                }
            }
        }
    }

    /// With `whole` all of the metadata is checked, not just what makes up its URL.
    fn embedded_resource(&mut self, object: &Map<String, Value>, name: &str, whole: bool) {
        for (field, check) in [
            (
                "apiVersion",
                api_version_error as fn(&str) -> Option<String>,
            ),
            ("kind", kind_error),
        ] {
            let at = self.at(&join(name, field));
            match object.get(field) {
                None => self.errors.push(Error::required(&at, "")),
                Some(Value::String(text)) if text.is_empty() => {
                    self.errors
                        .push(Error::invalid(&at, "", "must not be empty"));
                }
                Some(Value::String(text)) => {
                    if let Some(detail) = check(text) {
                        self.errors.push(Error::invalid(&at, text.as_str(), detail));
                    }
                }
                Some(other) => self
                    .errors
                    .push(Error::invalid(&at, other, "must be a string")),
            }
        }
        let Some(metadata) = object.get("metadata") else {
            return;
        };
        let name = join(name, "metadata");
        if let Some(schema) = object_meta() {
            let mut nested = Validator::new(self.base, Parts::ALL);
            nested.check(metadata, schema, &name, false, None);
            self.errors.append(nested.errors);
        }
        if whole {
            if let Some(metadata) = metadata.as_object() {
                let errors = validate_embedded_meta(metadata, &self.at(&name));
                self.errors.append(errors);
            }
            return;
        }
        let mut segment = |field: &str, problems: fn(&str) -> Vec<String>| {
            if let Some(text) = metadata.get(field).and_then(Value::as_str) {
                let at = self.at(&join(&name, field));
                for problem in problems(text) {
                    self.errors.push(Error::invalid(&at, text, problem));
                }
            }
        };
        segment("name", crate::meta::validation::is_path_segment_name);
        segment("namespace", |namespace| {
            if namespace.is_empty() {
                Vec::new()
            } else {
                is_dns1123_label(namespace)
            }
        });
    }
}

/// Validates the metadata of a resource that is not stored by itself, so it needs no name.
#[must_use]
pub fn validate_embedded_meta(metadata: &Map<String, Value>, path: &Path) -> ErrorList {
    let given = |key: &str| {
        let value = metadata.get(key).and_then(Value::as_str);
        value.is_some_and(|value| !value.is_empty())
    };
    let mut named = metadata.clone();
    if !given("name") {
        named.insert("name".to_owned(), "fakename".into());
    }
    validate_object_meta(&named, given("namespace"), name_is_path_segment, path)
}

fn object_meta() -> Option<Schema<'static>> {
    Tables::builtin()
        .kind("meta.k8s.io", "v1", "PartialObjectMetadata")?
        .child("metadata")
}

fn api_version_error(api_version: &str) -> Option<String> {
    (api_version.matches('/').count() > 1)
        .then(|| format!("unexpected GroupVersion string: {api_version}"))
}

fn kind_error(kind: &str) -> Option<String> {
    let problems = is_dns1035_label(&kind.to_lowercase());
    (!problems.is_empty()).then(|| {
        format!(
            "may have mixed case, but should otherwise match: {}",
            problems.join(",")
        )
    })
}

/// Indices of the elements that repeat an earlier one, each value reported
/// at its second occurrence only.
fn duplicates<'v>(items: impl Iterator<Item = &'v Value>) -> Vec<usize> {
    let mut seen = HashSet::new();
    let mut reported = HashSet::new();
    let mut indices = Vec::new();
    for (i, item) in items.enumerate() {
        let text = item.to_string();
        if seen.contains(&text) {
            if reported.insert(text) {
                indices.push(i);
            }
        } else {
            seen.insert(text);
        }
    }
    indices
}

fn is_base64(text: &str) -> bool {
    let bytes: Vec<u8> = text
        .bytes()
        .filter(|b| *b != b'\r' && *b != b'\n')
        .collect();
    let data = bytes
        .iter()
        .rposition(|b| *b != b'=')
        .map_or(0, |last| last + 1);
    bytes.len().is_multiple_of(4)
        && bytes.len() - data <= 2
        && bytes[..data]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/')
}

/// Memory a compiled pattern may take; a pattern that needs more is invalid.
const PATTERN_SIZE_LIMIT: usize = 2 * 1024 * 1024;
/// Patterns kept compiled; when full, all are dropped and compiled again on use.
const CACHED_PATTERNS: usize = 512;

type Compiled = Result<Arc<Regex>, String>;

/// The compiled form of a schema's `pattern`, or why it is not one. Each pattern
/// is compiled once, not per validated string, and within a size limit.
pub fn compiled_pattern(pattern: &str) -> Result<Arc<Regex>, String> {
    static CACHE: LazyLock<Mutex<HashMap<String, Compiled>>> = LazyLock::new(Mutex::default);
    let cached = {
        let cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
        cache.get(pattern).cloned()
    };
    if let Some(compiled) = cached {
        return compiled;
    }
    let compiled: Compiled = RegexBuilder::new(pattern)
        .size_limit(PATTERN_SIZE_LIMIT)
        .build()
        .map(Arc::new)
        .map_err(|error| error.to_string());
    let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    if cache.len() >= CACHED_PATTERNS {
        cache.clear();
    }
    cache.insert(pattern.to_owned(), compiled.clone());
    compiled
}

#[cfg(test)]
mod pattern_tests {
    use super::*;

    #[test]
    fn a_pattern_is_compiled_once() {
        let first = compiled_pattern("^a_pattern_compiled_once[0-9]+$").unwrap();
        let second = compiled_pattern("^a_pattern_compiled_once[0-9]+$").unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert!(first.is_match("a_pattern_compiled_once42"));
    }

    #[test]
    fn invalid_and_oversized_patterns_are_refused() {
        assert!(compiled_pattern("(unclosed").is_err());
        let huge = format!("^(?:{}){{1000}}$", "[a-z]{1000}".repeat(8));
        assert!(compiled_pattern(&huge).is_err());
    }
}
