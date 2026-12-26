//! The environment of device selectors in dynamic resource allocation: one variable,
//! `device`, with `driver`, `allowMultipleAllocations`, `attributes` and `capacity`,
//! the last two keyed by domain and then by name. A domain the device does not use
//! reads as an empty map, so `device.attributes["other.example"].x` fails on `x`.

use std::sync::{Arc, LazyLock};
use std::time::Instant;

use serde_json::json;
use v8s_api::quantity::Quantity;
use v8s_api::schema::OwnedSchema;

use crate::functions::semver::Semver;
use crate::overloads::QUANTITY;
use crate::types::Ty;
use crate::value::{Key, MapValue, Value};
use crate::{Activation, Budget, Env, EvalError, Program, Type};

/// What evaluating one selector against one device may cost.
pub const SELECTOR_COST_LIMIT: u64 = 1_000_000;

/// Bytes a selector may have.
pub const MAX_SELECTOR_LENGTH: usize = 10 * 1024;

pub(crate) const DEVICE: &str = "device";

/// Bytes the keys of attributes and capacities have at most: a domain, and a name in it.
pub(crate) const MAX_DOMAIN_LENGTH: u64 = 63;
pub(crate) const MAX_ID_LENGTH: u64 = 32;

/// A device as large as a ResourceSlice allows. String lengths count four bytes per
/// character: 16 stands for the 63 bytes of a driver name and the 64 of an attribute or
/// of its elements.
#[expect(clippy::expect_used, reason = "the schema is a constant")]
static SCHEMA: LazyLock<OwnedSchema> = LazyLock::new(|| {
    let attribute = json!({"x-kubernetes-int-or-string": true, "maxLength": 16});
    let capacity = json!({"x-kubernetes-preserve-unknown-fields": true});
    let by_domain = |values| {
        json!({
            "type": "object",
            "maxProperties": 32,
            "additionalProperties": {
                "type": "object",
                "maxProperties": 32,
                "additionalProperties": values,
            },
        })
    };
    OwnedSchema::from_openapi(&json!({
        "type": "object",
        "properties": {
            "driver": {"type": "string", "maxLength": 16},
            "allowMultipleAllocations": {"type": "boolean"},
            "attributes": by_domain(attribute),
            "capacity": by_domain(capacity),
        },
    }))
    .expect("the schema of a device is valid")
});

/// What the type checker knows of a device.
pub(crate) fn ty() -> Ty<'static> {
    let by_domain = |value| Ty::map(Ty::String, Ty::map(Ty::String, value));
    let fields = [
        ("driver", Ty::String),
        ("allowMultipleAllocations", Ty::Bool),
        ("attributes", by_domain(Ty::Dyn)),
        ("capacity", by_domain(QUANTITY.ty())),
    ];
    let fields = fields.map(|(name, ty)| (name.to_owned(), ty));
    Ty::object("kubernetes.DRADevice", fields)
}

/// The environment selectors compile against.
#[must_use]
pub fn env() -> Env<'static> {
    Env::new().variable(DEVICE, Type::Dyn).bindings(true)
}

/// Compiles a selector that is about to be stored, with the fields a device has, and
/// gives the most that evaluating it can cost.
///
/// # Errors
/// Why it is refused, as the API reports it: the expression does not compile, names a
/// field devices do not have or is no condition.
pub fn check(selector: &str) -> Result<u64, String> {
    let program = Env::new()
        .device(SCHEMA.root())
        .bindings(true)
        .check(selector)
        .map_err(|error| format!("compilation failed: {}", error.message))?;
    let result = program.result_type();
    if result.is("bool") || result.is("dyn") {
        Ok(program.max_cost())
    } else {
        Err(format!(
            "must evaluate to bool or the unknown type, not {result}"
        ))
    }
}

/// Whether the text is a semantic version, the only form a version attribute may have.
#[must_use]
pub fn is_version(text: &str) -> bool {
    Semver::parse(text).is_ok()
}

/// The value of one device attribute.
#[derive(Debug, Clone, Copy)]
pub enum Attribute<'a> {
    Int(i64),
    Bool(bool),
    String(&'a str),
    Version(&'a str),
    Ints(&'a [i64]),
    Bools(&'a [bool]),
    Strings(&'a [Box<str>]),
    Versions(&'a [Box<str>]),
}

impl Attribute<'_> {
    // `None` for a version that is not one.
    fn value(self) -> Option<Value> {
        let version = |text: &str| {
            Semver::parse(text)
                .ok()
                .map(|version| Value::Semver(Arc::new(version)))
        };
        Some(match self {
            Self::Int(i) => Value::Int(i),
            Self::Bool(b) => Value::Bool(b),
            Self::String(s) => Value::string(s),
            Self::Version(v) => version(v)?,
            Self::Ints(items) => Value::list(items.iter().map(|i| Value::Int(*i)).collect()),
            Self::Bools(items) => Value::list(items.iter().map(|b| Value::Bool(*b)).collect()),
            Self::Strings(items) => Value::list(items.iter().map(Value::string).collect()),
            Self::Versions(items) => Value::list(
                items
                    .iter()
                    .map(|v| version(v))
                    .collect::<Option<Vec<_>>>()?,
            ),
        })
    }
}

type Domains = Vec<(Arc<str>, MapValue)>;

/// A device as selectors see it.
#[derive(Debug)]
pub struct Device {
    driver: Arc<str>,
    allow_multiple_allocations: bool,
    attributes: Domains,
    capacity: Domains,
}

fn entry(domains: &mut Domains, domain: &str, name: &str, value: Value) {
    let key = Key::String(Arc::from(name));
    if let Some((_, names)) = domains.iter_mut().find(|(known, _)| &**known == domain) {
        names.insert(key, value);
    } else {
        let mut names = MapValue::default();
        names.insert(key, value);
        domains.push((Arc::from(domain), names));
    }
}

fn nested(domains: Domains) -> Value {
    let map: MapValue = domains
        .into_iter()
        .map(|(domain, names)| (Key::String(domain), Value::map(names)))
        .collect();
    Value::map(map.with_fallback(Value::map(MapValue::default())))
}

impl Device {
    #[must_use]
    pub fn new(driver: &str, allow_multiple_allocations: bool) -> Self {
        Self {
            driver: Arc::from(driver),
            allow_multiple_allocations,
            attributes: Vec::new(),
            capacity: Vec::new(),
        }
    }

    /// Adds an attribute; one whose version does not parse stays absent.
    pub fn attribute(&mut self, domain: &str, name: &str, attribute: Attribute<'_>) {
        if let Some(value) = attribute.value() {
            entry(&mut self.attributes, domain, name, value);
        }
    }

    pub fn capacity(&mut self, domain: &str, name: &str, quantity: &Quantity) {
        let value = Value::Quantity(Arc::new(quantity.clone()));
        entry(&mut self.capacity, domain, name, value);
    }

    /// Whether the selector accepts the device. The evaluation ends at `deadline`:
    /// that of the allocation it is part of.
    ///
    /// # Errors
    /// The expression's own error, a result that is not a boolean, the cost limit or
    /// the deadline.
    pub fn matches(self, selector: &Program, deadline: Instant) -> Result<bool, EvalError> {
        let device: MapValue = [
            ("driver", Value::String(self.driver)),
            (
                "allowMultipleAllocations",
                Value::Bool(self.allow_multiple_allocations),
            ),
            ("attributes", nested(self.attributes)),
            ("capacity", nested(self.capacity)),
        ]
        .into_iter()
        .map(|(name, value)| (Key::String(Arc::from(name)), value))
        .collect();
        let activation = Activation::new().bind(DEVICE, Value::map(device));
        let mut budget = Budget::new(SELECTOR_COST_LIMIT).with_deadline(deadline);
        match selector.eval(&activation, &mut budget)? {
            Value::Bool(matches) => Ok(matches),
            other => Err(EvalError::new(format!(
                "CEL result of type {} could not be converted to bool",
                other.type_name()
            ))),
        }
    }
}
