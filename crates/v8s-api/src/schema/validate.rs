//! Validation of a value against a schema: types, required fields, value
//! constraints, list uniqueness and the shape of embedded resources.
//!
//! This is the whole schema validation of a custom resource except its
//! `x-kubernetes-validations` rules. Built-in types carry no constraints in
//! their tables; for them it checks structure only.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use regex_lite::{Regex, RegexBuilder};
use serde_json::{Map, Value};

use super::{Correlated, Kind, ListType, Schema, Tables};
use crate::gofmt::{self, FloatStyle};
use crate::meta::validation::{is_dns1035_label, is_dns1123_label, is_dns1123_subdomain};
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
    ErrorList(validator.errors)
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
    ErrorList(validator.errors)
}

/// The repeated elements of the lists that declare themselves a set or a map.
#[must_use]
pub fn validate_lists(value: &Value, schema: Schema<'_>, path: &Path) -> ErrorList {
    let mut validator = Validator::new(path, Parts::LISTS);
    validator.walk(value, schema, "", false);
    ErrorList(validator.errors)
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
    ErrorList(validator.errors)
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
    errors: Vec<Error>,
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
        Value::Number(n) if n.is_f64() => "number",
        Value::Number(_) => "integer",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn is_integer(value: &Value) -> bool {
    match value {
        Value::Number(n) if n.is_f64() => n.as_f64().is_some_and(|f| f.fract() == 0.0),
        Value::Number(_) => true,
        _ => false,
    }
}

/// The JSON types a kind accepts, as the schema would name them, and whether
/// `value` is one of them.
fn expected_type(kind: Kind, value: &Value) -> Option<(&'static str, bool)> {
    Some(match kind {
        Kind::Bool => ("boolean", value.is_boolean()),
        Kind::Int32 | Kind::Int64 => ("integer", is_integer(value)),
        Kind::Double => ("number", value.is_number()),
        Kind::String | Kind::Bytes | Kind::Time | Kind::MicroTime => ("string", value.is_string()),
        Kind::Quantity => ("string", value.is_string() || value.is_number()),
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

fn number_text(n: f64) -> String {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "guarded by the range check"
    )]
    if n.fract() == 0.0 && n.abs() < 9e15 {
        (n as i64).to_string()
    } else {
        gofmt::float(n, FloatStyle::Print)
    }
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
            errors: Vec::new(),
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

    fn passes(&self, value: &Value, schema: Schema<'_>, name: &str) -> Vec<Error> {
        let mut nested = Validator::new(self.base, self.parts);
        nested.check(value, schema, name, false, None);
        nested.errors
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
        let before = self.errors.len();
        self.check_changed(value, schema, name, resource, old);
        if self.errors.len() > before && old.is_some_and(Correlated::unchanged) {
            self.errors.truncate(before);
        }
    }

    /// Visits everything a value holds for the parts that are not about single values.
    fn walk(&mut self, value: &Value, schema: Schema<'_>, name: &str, resource: bool) {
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
                    self.embedded_resource(object, name);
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
        // The zero time is written as null.
        let null_allowed =
            schema.nullable() || matches!(kind, Kind::Untyped | Kind::Time | Kind::MicroTime);
        if value.is_null() && null_allowed {
            return;
        }
        if let Some((ty, false)) = expected_type(kind, value) {
            self.wrong_type(name, json_type(value), ty, json_type(value));
            self.junctors(value, schema, name);
            return;
        }
        self.constraints(value, schema, name);
        match value {
            Value::String(text) => {
                let well_formed = match kind {
                    Kind::Time => text.parse::<Time>().is_ok(),
                    Kind::MicroTime => text.parse::<MicroTime>().is_ok(),
                    Kind::Quantity => text.parse::<Quantity>().is_ok(),
                    Kind::Bytes => is_base64(text),
                    _ => true,
                };
                if !well_formed && kind == Kind::Bytes {
                    self.not_base64(name);
                } else if !well_formed {
                    let format = match kind {
                        Kind::Quantity => "quantity",
                        _ => "date-time",
                    };
                    self.wrong_type(name, value, format, text);
                }
            }
            Value::Array(items) => {
                if self.parts.lists && schema.list_type_declared() {
                    self.list_uniqueness(items, schema, name);
                }
                if let Some(item) = schema.items() {
                    for (i, element) in items.iter().enumerate() {
                        let old = old.and_then(|old| old.index(i));
                        self.check(element, item, &format!("{name}[{i}]"), false, old.as_ref());
                    }
                }
            }
            Value::Object(object) => {
                for required in schema.required() {
                    if !object.contains_key(required) {
                        self.errors
                            .push(Error::required(&self.at(&join(name, required)), ""));
                    }
                }
                if self.parts.resources && (resource || schema.embedded_resource()) {
                    self.embedded_resource(object, name);
                }
                for (key, child) in object {
                    if let Some(child_schema) = schema.child(key) {
                        // Both objects are converted to the version of the request, so
                        // a change of these does not show.
                        let shown =
                            !name.is_empty() || !matches!(key.as_str(), "apiVersion" | "kind");
                        let old = old.filter(|_| shown).and_then(|old| old.key(key));
                        self.check(child, child_schema, &join(name, key), false, old.as_ref());
                    }
                }
            }
            _ => {}
        }
    }

    fn constraints(&mut self, value: &Value, schema: Schema<'_>, name: &str) {
        let v = schema.validation();
        let allowed: Vec<Value> = v
            .enumeration()
            .filter_map(|text| serde_json::from_str(text).ok())
            .collect();
        if !allowed.is_empty() && !allowed.contains(value) {
            let texts: Vec<String> = allowed
                .iter()
                .map(|a| a.as_str().map_or_else(|| a.to_string(), str::to_owned))
                .collect();
            let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
            self.errors
                .push(Error::not_supported(&self.at(name), value, &texts));
        }
        match value {
            Value::String(text) => {
                let length = count(text.chars().count());
                if let Some(max) = v.max_length().filter(|max| length > *max) {
                    self.errors.push(Error::too_long(&self.at(name), size(max)));
                }
                if let Some(min) = v.min_length().filter(|min| length < *min) {
                    self.errors
                        .push(Error::too_short(&self.at(name), size(min)));
                }
                if let Some(pattern) = v.pattern() {
                    match compiled_pattern(pattern) {
                        Ok(regex) if regex.is_match(text) => {}
                        Ok(_) => self.invalid(name, value, &format!("should match '{pattern}'")),
                        Err(error) => self.invalid(
                            name,
                            value,
                            &format!("should match '{pattern}, but pattern is invalid: {error}'"),
                        ),
                    }
                }
                if let Some(format) = v.format().filter(|format| !format_accepts(format, text)) {
                    if format == "byte" {
                        self.not_base64(name);
                    } else {
                        self.wrong_type(name, value, format, text);
                    }
                }
            }
            Value::Number(number) => {
                let Some(n) = number.as_f64() else { return };
                if let Some((max, exclusive)) = v.maximum()
                    && (n > max || (exclusive && n >= max))
                {
                    let relation = if exclusive {
                        "less than"
                    } else {
                        "less than or equal to"
                    };
                    self.invalid(
                        name,
                        value,
                        &format!("should be {relation} {}", number_text(max)),
                    );
                }
                if let Some((min, exclusive)) = v.minimum()
                    && (n < min || (exclusive && n <= min))
                {
                    let relation = if exclusive {
                        "greater than"
                    } else {
                        "greater than or equal to"
                    };
                    self.invalid(
                        name,
                        value,
                        &format!("should be {relation} {}", number_text(min)),
                    );
                }
                if let Some(factor) = v.multiple_of()
                    && (n / factor).fract() != 0.0
                {
                    let what = format!("should be a multiple of {}", number_text(factor));
                    self.invalid(name, value, &what);
                }
            }
            Value::Array(items) => {
                let length = count(items.len());
                if let Some(max) = v.max_items().filter(|max| length > *max) {
                    self.errors
                        .push(Error::too_many(&self.at(name), items.len(), size(max)));
                }
                if let Some(min) = v.min_items().filter(|min| length < *min) {
                    self.errors
                        .push(Error::too_few(&self.at(name), items.len(), size(min)));
                }
                if v.unique_items() && !duplicates(items.iter()).is_empty() {
                    self.invalid(name, "", "shouldn't contain duplicates");
                }
            }
            Value::Object(object) => {
                let length = count(object.len());
                if let Some(max) = v.max_properties().filter(|max| length > *max) {
                    self.errors
                        .push(Error::too_many(&self.at(name), object.len(), size(max)));
                }
                if let Some(min) = v.min_properties().filter(|min| length < *min) {
                    self.errors
                        .push(Error::too_few(&self.at(name), object.len(), size(min)));
                }
            }
            _ => {}
        }
        self.junctors(value, schema, name);
    }

    /// `allOf`, `anyOf`, `oneOf` and `not`. Their own errors are located at
    /// the base path and name the failing field in the message.
    fn junctors(&mut self, value: &Value, schema: Schema<'_>, name: &str) {
        let v = schema.validation();
        let quoted = gofmt::quote(name);
        let fail = |this: &mut Self, what: String, mut causes: Vec<Error>| {
            this.errors
                .push(Error::invalid(this.base, "", format!("{quoted} {what}")));
            this.errors.append(&mut causes);
        };

        let clauses: Vec<Vec<Error>> = v
            .all_of()
            .map(|clause| self.passes(value, clause, name))
            .collect();
        if clauses.iter().any(|errors| !errors.is_empty()) {
            let none = clauses.iter().all(|errors| !errors.is_empty());
            let suffix = if none { ". None validated" } else { "" };
            let causes = clauses.into_iter().flatten().collect();
            fail(
                self,
                format!("must validate all the schemas (allOf){suffix}"),
                causes,
            );
        }

        let mut alternatives: Vec<Vec<Error>> = v
            .any_of()
            .map(|clause| self.passes(value, clause, name))
            .collect();
        if !alternatives.is_empty() && alternatives.iter().all(|errors| !errors.is_empty()) {
            alternatives.sort_by_key(Vec::len);
            let closest = alternatives.swap_remove(0);
            fail(
                self,
                "must validate at least one schema (anyOf)".to_owned(),
                closest,
            );
        }

        let mut alternatives: Vec<Vec<Error>> = v
            .one_of()
            .map(|clause| self.passes(value, clause, name))
            .collect();
        let valid = alternatives
            .iter()
            .filter(|errors| errors.is_empty())
            .count();
        if !alternatives.is_empty() && valid != 1 {
            let found = match valid {
                0 => "Found none valid".to_owned(),
                n => format!("Found {n} valid alternatives"),
            };
            alternatives.sort_by_key(Vec::len);
            let closest = if valid == 0 {
                alternatives.swap_remove(0)
            } else {
                Vec::new()
            };
            fail(
                self,
                format!("must validate one and only one schema (oneOf). {found}"),
                closest,
            );
        }

        if let Some(clause) = v.none_of()
            && self.passes(value, clause, name).is_empty()
        {
            fail(
                self,
                "must not validate the schema (not)".to_owned(),
                Vec::new(),
            );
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

    fn embedded_resource(&mut self, object: &Map<String, Value>, name: &str) {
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
            self.errors.append(&mut nested.errors);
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

fn matches(pattern: &str, text: &str) -> bool {
    compiled_pattern(pattern).is_ok_and(|regex| regex.is_match(text))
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

/// Whether `text` is of the string format. Formats without a check here
/// accept everything, as do formats the API does not know.
fn format_accepts(format: &str, text: &str) -> bool {
    const UUID_HEAD: &str = "[0-9a-f]{8}-?[0-9a-f]{4}-?";
    const UUID_TAIL: &str = "[0-9a-f]{12}$";
    match format.replace('-', "").as_str() {
        "datetime" => text.parse::<MicroTime>().is_ok() || text.parse::<Time>().is_ok(),
        "date" => matches(r"^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$", text),
        "byte" => is_base64(text),
        "ipv4" => text.parse::<Ipv4Addr>().is_ok(),
        "ipv6" => text.parse::<Ipv6Addr>().is_ok(),
        "cidr" => crate::cidr::split(text).is_some(),
        "mac" => matches(
            r"^(?i)([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$|^(?i)([0-9a-f]{2}[:-]){7}[0-9a-f]{2}$|^(?i)([0-9a-f]{4}\.){2}[0-9a-f]{4}$",
            text,
        ),
        "uuid" => matches(
            &format!("(?i)^{UUID_HEAD}[0-9a-f]{{4}}-?[0-9a-f]{{4}}-?{UUID_TAIL}"),
            text,
        ),
        "uuid3" => matches(
            &format!("(?i)^{UUID_HEAD}3[0-9a-f]{{3}}-?[0-9a-f]{{4}}-?{UUID_TAIL}"),
            text,
        ),
        "uuid4" => matches(
            &format!("(?i)^{UUID_HEAD}4[0-9a-f]{{3}}-?[89ab][0-9a-f]{{3}}-?{UUID_TAIL}"),
            text,
        ),
        "uuid5" => matches(
            &format!("(?i)^{UUID_HEAD}5[0-9a-f]{{3}}-?[89ab][0-9a-f]{{3}}-?{UUID_TAIL}"),
            text,
        ),
        "hostname" => {
            text.len() <= 255
                && matches(
                    r"^([a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])(\.([a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9\-]{0,61}[a-zA-Z0-9]))*$",
                    text,
                )
        }
        "hexcolor" => matches("^#?([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$", text),
        "ssn" => matches(r"^\d{3}[- ]?\d{2}[- ]?\d{4}$", text),
        "bsonobjectid" => matches("^[0-9a-fA-F]{24}$", text),
        "k8sshortname" => is_dns1123_label(text).is_empty(),
        "k8slongname" => is_dns1123_subdomain(text).is_empty(),
        _ => true,
    }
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
