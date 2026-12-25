//! CEL values and their mapping from and to JSON.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use v8s_api::quantity::Quantity;
use v8s_api::schema::{Kind, Schema};
use v8s_api::value::MAX_DEPTH;

use crate::cost::{Budget, MEMORY_LIMIT, PER_CALL_LIMIT, Tracker};
use crate::error::EvalError;
use crate::functions::authz::Authz;
use crate::functions::cidr::Cidr;
use crate::functions::format::Format;
use crate::functions::semver::Semver;
use crate::functions::url::Url;
use crate::list::List;
use crate::time::{Duration, Timestamp};

/// A CEL value. Cheap to clone: aggregates are shared.
#[derive(Debug, Clone)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Double(f64),
    String(Arc<str>),
    Bytes(Arc<[u8]>),
    List(Arc<List>),
    Map(Arc<MapValue>),
    /// A constructed object: `Object{…}`, `Object.spec{…}`, `JSONPatch{…}`.
    Object(Arc<ObjectValue>),
    Timestamp(Timestamp),
    Duration(Duration),
    Optional(Option<Arc<Value>>),
    Type(Arc<str>),
    Quantity(Arc<Quantity>),
    Ip(IpAddr),
    Cidr(Cidr),
    Url(Arc<Url>),
    Semver(Arc<Semver>),
    Format(Format),
    Authz(Arc<Authz>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct ObjectValue {
    pub type_name: Arc<str>,
    pub fields: BTreeMap<Arc<str>, Value>,
}

/// A map key. Integers of either signedness are one key space, as CEL compares them.
#[derive(Debug, Clone)]
pub enum Key {
    Bool(bool),
    Int(i64),
    Uint(u64),
    String(Arc<str>),
}

impl Key {
    fn rank(&self) -> (u8, i128) {
        match self {
            Self::Bool(b) => (0, i128::from(*b)),
            Self::Int(i) => (1, i128::from(*i)),
            Self::Uint(u) => (1, i128::from(*u)),
            Self::String(_) => (2, 0),
        }
    }

    pub(crate) fn from_value(value: &Value) -> Option<Self> {
        Some(match value {
            Value::Bool(b) => Self::Bool(*b),
            Value::Int(i) => Self::Int(*i),
            Value::Uint(u) => Self::Uint(*u),
            Value::String(s) => Self::String(Arc::clone(s)),
            #[expect(
                clippy::cast_possible_truncation,
                reason = "the value is integral and in range"
            )]
            Value::Double(d)
                if d.fract() == 0.0 && *d >= -9_223_372_036_854_775_808.0 && *d < 9.3e18 =>
            {
                Self::Int(*d as i64)
            }
            _ => return None,
        })
    }

    pub(crate) fn to_value(&self) -> Value {
        match self {
            Self::Bool(b) => Value::Bool(*b),
            Self::Int(i) => Value::Int(*i),
            Self::Uint(u) => Value::Uint(*u),
            Self::String(s) => Value::String(Arc::clone(s)),
        }
    }
}

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Key {}

impl PartialOrd for Key {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Key {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::String(a), Self::String(b)) => a.cmp(b),
            _ => self.rank().cmp(&other.rank()),
        }
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bool(b) => write!(f, "{b}"),
            Self::Int(i) => write!(f, "{i}"),
            Self::Uint(u) => write!(f, "{u}"),
            Self::String(s) => f.write_str(s),
        }
    }
}

/// A map. String keys, by far the most common, are found without building a key.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MapValue {
    strings: BTreeMap<Arc<str>, Value>,
    others: BTreeMap<Key, Value>,
    /// What indexing and selection yield for a key the map does not hold.
    fallback: Option<Value>,
}

impl MapValue {
    #[must_use]
    pub fn len(&self) -> usize {
        self.strings.len() + self.others.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    pub fn field(&self, name: &str) -> Option<&Value> {
        self.strings.get(name)
    }

    pub(crate) fn get(&self, key: &Key) -> Option<&Value> {
        match key {
            Key::String(name) => self.strings.get(name),
            other => self.others.get(other),
        }
    }

    /// As [`MapValue::get`], with the map's fallback for a key it does not hold.
    pub(crate) fn lookup(&self, key: &Key) -> Option<&Value> {
        self.get(key).or(self.fallback.as_ref())
    }

    pub(crate) fn lookup_field(&self, name: &str) -> Option<&Value> {
        self.strings.get(name).or(self.fallback.as_ref())
    }

    pub(crate) fn with_fallback(mut self, value: Value) -> Self {
        self.fallback = Some(value);
        self
    }

    /// The value the key held before, if any.
    pub(crate) fn insert(&mut self, key: Key, value: Value) -> Option<Value> {
        match key {
            Key::String(name) => self.strings.insert(name, value),
            other => self.others.insert(other, value),
        }
    }

    /// Entries in key order: booleans, numbers, then strings.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (Key, &Value)> {
        self.others
            .iter()
            .map(|(key, value)| (key.clone(), value))
            .chain(
                self.strings
                    .iter()
                    .map(|(name, value)| (Key::String(Arc::clone(name)), value)),
            )
    }

    pub(crate) fn strings(&self) -> impl Iterator<Item = (&Arc<str>, &Value)> {
        self.strings.iter()
    }

    pub(crate) fn has_only_string_keys(&self) -> bool {
        self.others.is_empty()
    }
}

impl FromIterator<(Key, Value)> for MapValue {
    fn from_iter<I: IntoIterator<Item = (Key, Value)>>(entries: I) -> Self {
        let mut map = Self::default();
        for (key, value) in entries {
            map.insert(key, value);
        }
        map
    }
}

/// A value has no JSON form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotJson {
    #[error("{0} has no JSON representation")]
    Kind(String),
    /// Written out it would not fit into memory.
    #[error("the value is too large for JSON")]
    TooLarge,
    #[error("the value nests deeper than {MAX_DEPTH} levels")]
    TooDeep,
}

fn json_object<'v>(
    fields: impl Iterator<Item = (&'v Arc<str>, &'v Value)>,
    levels: usize,
    left: &mut u64,
) -> Result<serde_json::Value, NotJson> {
    fields
        .map(|(name, value)| {
            *left = left.saturating_sub(name.len() as u64);
            Ok((name.to_string(), value.json(levels, left)?))
        })
        .collect::<Result<_, NotJson>>()
        .map(serde_json::Value::Object)
}

impl Value {
    #[must_use]
    pub fn string(text: impl AsRef<str>) -> Self {
        Self::String(Arc::from(text.as_ref()))
    }

    pub(crate) fn list(items: Vec<Self>) -> Self {
        Self::List(Arc::new(items.into()))
    }

    pub(crate) fn map(entries: MapValue) -> Self {
        Self::Map(Arc::new(entries))
    }

    pub(crate) fn some(value: Self) -> Self {
        Self::Optional(Some(Arc::new(value)))
    }

    /// The value of a JSON document with no schema: numbers without fraction or exponent
    /// are integers, everything else is what it looks like.
    #[must_use]
    pub fn from_json(json: &serde_json::Value) -> Self {
        Self::convert(json, None)
    }

    /// The value of a JSON document described by a schema: dates become timestamps,
    /// durations durations and base64 bytes, and fields with a schema default of unknown
    /// shape stay dynamic.
    #[must_use]
    pub fn from_json_typed(json: &serde_json::Value, schema: Schema<'_>) -> Self {
        Self::convert(json, Some(schema))
    }

    fn convert(json: &serde_json::Value, schema: Option<Schema<'_>>) -> Self {
        use serde_json::Value as J;
        match json {
            J::Null => Self::Null,
            J::Bool(b) => Self::Bool(*b),
            J::Number(n) => {
                if let Some(i) = n.as_i64() {
                    if schema.is_some_and(|s| s.kind() == Kind::Double) {
                        #[expect(clippy::cast_precision_loss, reason = "the schema says number")]
                        return Self::Double(i as f64);
                    }
                    Self::Int(i)
                } else if let Some(u) = n.as_u64() {
                    Self::Uint(u)
                } else {
                    Self::Double(n.as_f64().unwrap_or(f64::NAN))
                }
            }
            J::String(s) => {
                let kind = schema.map(Schema::kind);
                let format = schema.and_then(|s| s.validation().format());
                match (kind, format) {
                    (Some(Kind::Time | Kind::MicroTime), _) | (_, Some("date-time")) => s
                        .parse::<Timestamp>()
                        .map_or_else(|_| Self::string(s), Self::Timestamp),
                    (_, Some("date")) => format!("{s}T00:00:00Z")
                        .parse::<Timestamp>()
                        .map_or_else(|_| Self::string(s), Self::Timestamp),
                    (_, Some("duration")) => s
                        .parse::<Duration>()
                        .map_or_else(|_| Self::string(s), Self::Duration),
                    (Some(Kind::Bytes), _) | (_, Some("byte")) => {
                        crate::functions::base64_decode(s)
                            .map_or_else(|| Self::string(s), |b| Self::Bytes(b.into()))
                    }
                    _ => Self::string(s),
                }
            }
            J::Array(items) => {
                let element = schema.and_then(Schema::items);
                Self::list(items.iter().map(|i| Self::convert(i, element)).collect())
            }
            J::Object(fields) => Self::map(
                fields
                    .iter()
                    .map(|(name, value)| {
                        let child = schema.and_then(|s| s.child(name));
                        (
                            Key::String(Arc::from(name.as_str())),
                            Self::convert(value, child),
                        )
                    })
                    .collect(),
            ),
        }
    }

    /// The JSON form of a result.
    ///
    /// # Errors
    /// For values JSON cannot hold: optionals, types, non-finite numbers, maps with
    /// keys that are not strings, the opaque library types, and a value that nests
    /// deeper than an object may or holds others so many times over that it would not
    /// fit into memory written out.
    pub fn to_json(&self) -> Result<serde_json::Value, NotJson> {
        let mut left = MEMORY_LIMIT;
        self.json(MAX_DEPTH, &mut left)
    }

    /// `levels` is how many may be below, `left` how many bytes the rest of the document
    /// may take.
    fn json(&self, levels: usize, left: &mut u64) -> Result<serde_json::Value, NotJson> {
        use serde_json::Value as J;
        *left = left
            .checked_sub(32 + self.bytes())
            .ok_or(NotJson::TooLarge)?;
        let below = || levels.checked_sub(1).ok_or(NotJson::TooDeep);
        Ok(match self {
            Self::Null => J::Null,
            Self::Bool(b) => J::Bool(*b),
            Self::Int(i) => J::from(*i),
            Self::Uint(u) => J::from(*u),
            Self::Double(d) => serde_json::Number::from_f64(*d)
                .map(J::Number)
                .ok_or_else(|| NotJson::Kind(format!("{d}")))?,
            Self::String(s) => J::String(s.to_string()),
            Self::Bytes(b) => J::String(crate::functions::base64_encode(b)),
            Self::List(items) => {
                let below = below()?;
                let items = items.iter().map(|item| item.json(below, left));
                J::Array(items.collect::<Result<_, _>>()?)
            }
            Self::Map(entries) => {
                if !entries.has_only_string_keys() {
                    return Err(NotJson::Kind(
                        "a map with keys that are not strings".to_owned(),
                    ));
                }
                json_object(entries.strings(), below()?, left)?
            }
            Self::Object(object) => json_object(object.fields.iter(), below()?, left)?,
            Self::Timestamp(t) => J::String(t.to_string()),
            Self::Duration(d) => J::String(d.to_string()),
            Self::Quantity(q) => J::String(q.to_string()),
            other => return Err(NotJson::Kind(other.type_name().to_string())),
        })
    }

    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    /// The name `type(v)` prints.
    #[must_use]
    pub fn type_name(&self) -> &str {
        match self {
            Self::Null => "null_type",
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::Uint(_) => "uint",
            Self::Double(_) => "double",
            Self::String(_) => "string",
            Self::Bytes(_) => "bytes",
            Self::List(_) => "list",
            Self::Map(_) => "map",
            Self::Object(object) => &object.type_name,
            Self::Timestamp(_) => "google.protobuf.Timestamp",
            Self::Duration(_) => "google.protobuf.Duration",
            Self::Optional(_) => "optional_type",
            Self::Type(_) => "type",
            Self::Quantity(_) => "kubernetes.Quantity",
            Self::Ip(_) => "net.IP",
            Self::Cidr(_) => "net.CIDR",
            Self::Url(_) => "kubernetes.URL",
            Self::Semver(_) => "kubernetes.Semver",
            Self::Format(_) => "kubernetes.NamedFormat",
            Self::Authz(authz) => authz.type_name(),
        }
    }

    /// The length of the text or the digits this value consists of, if it does.
    pub(crate) fn bytes(&self) -> u64 {
        (match self {
            Self::String(s) => s.len(),
            Self::Bytes(b) => b.len(),
            Self::Url(url) => url.len(),
            Self::Semver(version) => version.len(),
            Self::Authz(authz) => authz.len(),
            Self::Quantity(quantity) => quantity.digit_bytes(),
            _ => 0,
        }) as u64
    }

    /// Bytes this value holds, counted the way the memory guard does.
    pub(crate) fn weight(&self) -> u64 {
        match self {
            Self::List(items) => 16 * items.len() as u64,
            Self::Map(entries) => 32 * entries.len() as u64,
            _ => self.bytes(),
        }
    }

    /// CEL equality with numbers compared across their types. Values of different kinds
    /// are unequal rather than an error, and so are those that cannot be compared or
    /// take more than one expression may spend.
    #[must_use]
    pub fn equals(&self, other: &Self) -> bool {
        let mut budget = Budget::new(PER_CALL_LIMIT);
        self.same(other, &mut Tracker::new(&mut budget))
            .unwrap_or(false)
    }

    /// [`Value::equals`] within an evaluation, with the error of comparing sets of what
    /// is no scalar.
    pub(crate) fn same(&self, other: &Self, tracker: &mut Tracker<'_>) -> Result<bool, EvalError> {
        tracker.step(1)?;
        Ok(match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::String(a), Self::String(b)) => {
                a.len() == b.len() && {
                    tracker.read(self.bytes())?;
                    a == b
                }
            }
            (Self::Bytes(a), Self::Bytes(b)) => {
                a.len() == b.len() && {
                    tracker.read(self.bytes())?;
                    a == b
                }
            }
            (Self::List(a), Self::List(b)) => a.same(b, tracker)?,
            (Self::Map(a), Self::Map(b)) => {
                if a.len() != b.len() {
                    return Ok(false);
                }
                for (key, value) in a.iter() {
                    match b.get(&key) {
                        Some(other) if value.same(other, tracker)? => {}
                        _ => return Ok(false),
                    }
                }
                true
            }
            (Self::Object(a), Self::Object(b)) => {
                if a.type_name != b.type_name || a.fields.len() != b.fields.len() {
                    return Ok(false);
                }
                for (key, value) in &a.fields {
                    match b.fields.get(key) {
                        Some(other) if value.same(other, tracker)? => {}
                        _ => return Ok(false),
                    }
                }
                true
            }
            (Self::Timestamp(a), Self::Timestamp(b)) => a == b,
            (Self::Duration(a), Self::Duration(b)) => a == b,
            (Self::Optional(a), Self::Optional(b)) => match (a, b) {
                (None, None) => true,
                (Some(a), Some(b)) => a.same(b, tracker)?,
                _ => false,
            },
            (Self::Type(a), Self::Type(b)) => a == b,
            (Self::Quantity(a), Self::Quantity(b)) => {
                tracker.read(self.bytes())?;
                a.cmp(b) == Ordering::Equal
            }
            (Self::Ip(a), Self::Ip(b)) => a == b,
            (Self::Cidr(a), Self::Cidr(b)) => a == b,
            (Self::Url(a), Self::Url(b)) => {
                tracker.read(self.bytes())?;
                a == b
            }
            (Self::Semver(a), Self::Semver(b)) => {
                tracker.read(self.bytes())?;
                a.compare(b) == Ordering::Equal
            }
            (Self::Format(a), Self::Format(b)) => a == b,
            (Self::Authz(a), Self::Authz(b)) => {
                tracker.read(self.bytes())?;
                a == b
            }
            _ => self.compare_numbers(other) == Some(Ordering::Equal),
        })
    }

    fn compare_numbers(&self, other: &Self) -> Option<Ordering> {
        #[expect(clippy::cast_precision_loss, reason = "CEL compares through double")]
        fn int_double(i: i128, d: f64) -> Option<Ordering> {
            if d.is_nan() {
                return None;
            }
            if d >= 1.9e19 {
                return Some(Ordering::Less);
            }
            if d <= -9.3e18 {
                return Some(Ordering::Greater);
            }
            (i as f64).partial_cmp(&d)
        }
        match (self, other) {
            (Self::Int(a), Self::Int(b)) => Some(a.cmp(b)),
            (Self::Uint(a), Self::Uint(b)) => Some(a.cmp(b)),
            (Self::Double(a), Self::Double(b)) => a.partial_cmp(b),
            (Self::Int(a), Self::Uint(b)) => Some(i128::from(*a).cmp(&i128::from(*b))),
            (Self::Uint(a), Self::Int(b)) => Some(i128::from(*a).cmp(&i128::from(*b))),
            (Self::Int(a), Self::Double(b)) => int_double(i128::from(*a), *b),
            (Self::Uint(a), Self::Double(b)) => int_double(i128::from(*a), *b),
            (Self::Double(a), Self::Int(b)) => {
                int_double(i128::from(*b), *a).map(Ordering::reverse)
            }
            (Self::Double(a), Self::Uint(b)) => {
                int_double(i128::from(*b), *a).map(Ordering::reverse)
            }
            _ => None,
        }
    }

    /// The order `<` uses. `None` when the kinds have no order between them, or for NaN.
    pub(crate) fn compare(&self, other: &Self) -> Option<Ordering> {
        match (self, other) {
            (Self::Bool(a), Self::Bool(b)) => Some(a.cmp(b)),
            (Self::String(a), Self::String(b)) => Some(a.cmp(b)),
            (Self::Bytes(a), Self::Bytes(b)) => Some(a.cmp(b)),
            (Self::Timestamp(a), Self::Timestamp(b)) => Some(a.cmp(b)),
            (Self::Duration(a), Self::Duration(b)) => Some(a.cmp(b)),
            _ => self.compare_numbers(other),
        }
    }

    /// [`Value::compare`] as an order that holds for any three values: an integer that
    /// only rounds to a double is not equal to it, and NaN comes last.
    pub(crate) fn sort_order(&self, other: &Self) -> Ordering {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a double an integer of 64 bits rounds to is whole and in range"
        )]
        let whole = |value: &Self| match value {
            Self::Int(i) => i128::from(*i),
            Self::Uint(u) => i128::from(*u),
            Self::Double(d) => *d as i128,
            _ => 0,
        };
        let nan = |value: &Self| matches!(value, Self::Double(d) if d.is_nan());
        match (self, other, self.compare(other)) {
            (Self::Double(_), Self::Int(_) | Self::Uint(_), Some(Ordering::Equal))
            | (Self::Int(_) | Self::Uint(_), Self::Double(_), Some(Ordering::Equal)) => {
                whole(self).cmp(&whole(other))
            }
            (_, _, Some(order)) => order,
            _ => nan(self).cmp(&nan(other)),
        }
    }

    pub(crate) fn is_comparable_with(&self, other: &Self) -> bool {
        let numeric = |v: &Self| matches!(v, Self::Int(_) | Self::Uint(_) | Self::Double(_));
        (numeric(self) && numeric(other))
            || matches!(
                (self, other),
                (Self::Bool(_), Self::Bool(_))
                    | (Self::String(_), Self::String(_))
                    | (Self::Bytes(_), Self::Bytes(_))
                    | (Self::Timestamp(_), Self::Timestamp(_))
                    | (Self::Duration(_), Self::Duration(_))
            )
    }
}

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        self.equals(other)
    }
}
