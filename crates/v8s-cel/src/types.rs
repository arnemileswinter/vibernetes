//! The types expressions are checked with, before they run: cel-go's type system, with
//! object types read from schemas and from the declarations in [`crate::declarations`].

use std::fmt;
use std::sync::Arc;

use v8s_api::schema::{Kind, Schema};

use crate::reserved;

/// The type an expression evaluates to.
#[derive(Debug, Clone, Default)]
pub struct ResultType(Ty<'static>);

impl ResultType {
    /// Whether this is exactly the type of that name, as cel-go writes it: `bool`,
    /// `null_type`, `list(string)`. What is only known when the expression runs is `dyn`.
    #[must_use]
    pub fn is(&self, name: &str) -> bool {
        self.to_string() == name
    }

    pub(crate) fn of(ty: &Ty<'_>) -> Self {
        Self(ty.detached())
    }

    /// The type of a policy variable with that result: scalars, and lists and maps of
    /// them. Any other is only known when the expression runs.
    pub(crate) fn of_variable(&self) -> Ty<'static> {
        self.0.as_variable()
    }
}

impl fmt::Display for ResultType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.write(f, Names::Runtime)
    }
}

/// Parts a type may have. A larger one is `dyn`: each comprehension over a map of its own
/// variable doubles its type.
const MAX_WEIGHT: u32 = 1000;

/// A stand-in for a type, bound while an expression is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Param {
    /// Of a function's declaration.
    Declared(&'static str),
    /// Of one call, or of an empty list or map.
    Fresh(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Head {
    List,
    Map,
    /// The type of a type.
    Type,
    /// Known by its name and parameters only.
    Opaque(&'static str),
}

pub(crate) const OPTIONAL: Head = Head::Opaque("optional_type");

#[derive(Debug, PartialEq)]
pub(crate) struct Parts<'s> {
    types: Vec<Ty<'s>>,
    weight: u32,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) enum Ty<'s> {
    /// Of an expression with a problem that is reported already.
    Error,
    #[default]
    Dyn,
    Null,
    Bool,
    Int,
    Uint,
    Double,
    String,
    Bytes,
    Timestamp,
    Duration,
    Param(Param),
    Object(Object<'s>),
    Compound(Head, Arc<Parts<'s>>),
}

/// An object type. Two are the same if their names are.
#[derive(Debug, Clone)]
pub(crate) struct Object<'s> {
    pub name: Arc<str>,
    fields: Fields<'s>,
}

impl PartialEq for Object<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

#[derive(Debug, Clone)]
enum Fields<'s> {
    Schema(Schema<'s>),
    Declared(&'static [(&'static str, Sig)]),
    /// The variables of a policy.
    Named(Arc<[(String, Ty<'static>)]>),
    /// Any, of any type.
    Open,
    /// Not known: none can be selected.
    Hidden,
}

/// What selecting a field yields.
pub(crate) enum Field<'s> {
    Of(Ty<'s>),
    Undefined,
    /// The type does not say what fields it has.
    Unresolved,
}

/// How types are written: in messages of the checker, or as the names values have.
#[derive(Clone, Copy, PartialEq)]
enum Names {
    Checked,
    Runtime,
}

impl<'s> Ty<'s> {
    fn compound(head: Head, types: Vec<Self>) -> Self {
        let weight = types.iter().map(Self::weight).fold(1, u32::saturating_add);
        if weight > MAX_WEIGHT {
            return Self::Dyn;
        }
        Self::Compound(head, Arc::new(Parts { types, weight }))
    }

    fn weight(&self) -> u32 {
        match self {
            Self::Compound(_, parts) => parts.weight,
            _ => 1,
        }
    }

    pub fn list(items: Self) -> Self {
        Self::compound(Head::List, vec![items])
    }

    pub fn map(keys: Self, values: Self) -> Self {
        Self::compound(Head::Map, vec![keys, values])
    }

    pub fn type_of(ty: Self) -> Self {
        Self::compound(Head::Type, vec![ty])
    }

    pub fn optional(ty: Self) -> Self {
        Self::compound(OPTIONAL, vec![ty])
    }

    /// The same compound of other parts.
    pub fn with(head: Head, types: Vec<Self>) -> Self {
        Self::compound(head, types)
    }

    pub fn parts(&self) -> &[Self] {
        match self {
            Self::Compound(_, parts) => &parts.types,
            _ => &[],
        }
    }

    /// The type inside an optional.
    pub fn unwrapped(&self) -> Option<&Self> {
        match self {
            Self::Compound(head, parts) if *head == OPTIONAL => parts.types.first(),
            _ => None,
        }
    }

    pub fn open_object(name: &str) -> Self {
        Self::Object(Object {
            name: Arc::from(name),
            fields: Fields::Open,
        })
    }

    pub fn variables(fields: impl IntoIterator<Item = (String, Ty<'static>)>) -> Self {
        Self::object("kubernetes.variables", fields)
    }

    pub fn object(name: &str, fields: impl IntoIterator<Item = (String, Ty<'static>)>) -> Self {
        Self::Object(Object {
            name: Arc::from(name),
            fields: Fields::Named(fields.into_iter().collect()),
        })
    }

    /// The type of values of the schema. An object type goes by the way that leads to it:
    /// `name` is that of the outermost one.
    pub fn of_schema(schema: Schema<'s>, name: String) -> Self {
        // The value schema of a map; a schema that says nothing leaves an object one with
        // the fields it declares.
        let values = schema.additional().filter(|values| match schema.kind() {
            Kind::Struct => values.kind() != Kind::Untyped,
            _ => true,
        });
        match schema.kind() {
            Kind::Struct | Kind::Map => match values {
                Some(values) => {
                    let values = Self::of_schema(values, format!("{name}.@elem"));
                    Self::map(Self::String, values)
                }
                None => Self::Object(Object {
                    name: name.into(),
                    fields: Fields::Schema(schema),
                }),
            },
            Kind::List => Self::list(match schema.items() {
                Some(items) => Self::of_schema(items, format!("{name}.@idx")),
                None => Self::Dyn,
            }),
            Kind::Bool => Self::Bool,
            Kind::Int32 | Kind::Int64 => Self::Int,
            Kind::Double => Self::Double,
            Kind::Bytes => Self::Bytes,
            Kind::Time | Kind::MicroTime => Self::Timestamp,
            Kind::String => match schema.validation().format() {
                Some("date" | "date-time") => Self::Timestamp,
                Some("duration") => Self::Duration,
                _ => Self::String,
            },
            _ => Self::Dyn,
        }
    }

    pub fn has_param(&self) -> bool {
        matches!(self, Self::Param(_)) || self.parts().iter().any(Self::has_param)
    }

    /// Adds the parameters of the type that are not among those given.
    pub fn params(&self, known: &mut Vec<Param>) {
        if let Self::Param(param) = self
            && !known.contains(param)
        {
            known.push(*param);
        }
        for part in self.parts() {
            part.params(known);
        }
    }

    pub fn is_dyn_or_error(&self) -> bool {
        matches!(self, Self::Dyn | Self::Error)
    }

    /// The name values of the type have when the expression runs.
    pub fn runtime_name(&self) -> &str {
        match self {
            Self::Error => "error",
            Self::Dyn => "dyn",
            Self::Null => "null_type",
            Self::Bool => "bool",
            Self::Int => "int",
            Self::Uint => "uint",
            Self::Double => "double",
            Self::String => "string",
            Self::Bytes => "bytes",
            Self::Timestamp => "google.protobuf.Timestamp",
            Self::Duration => "google.protobuf.Duration",
            Self::Param(Param::Declared(name)) => name,
            Self::Param(Param::Fresh(_)) => "dyn",
            Self::Object(object) => &object.name,
            Self::Compound(head, _) => match head {
                Head::List => "list",
                Head::Map => "map",
                Head::Type => "type",
                Head::Opaque(name) => name,
            },
        }
    }

    fn write(&self, f: &mut fmt::Formatter<'_>, names: Names) -> fmt::Result {
        match self {
            Self::Error if names == Names::Checked => f.write_str("!error!"),
            Self::Null if names == Names::Checked => f.write_str("null"),
            Self::Timestamp if names == Names::Checked => f.write_str("timestamp"),
            Self::Duration if names == Names::Checked => f.write_str("duration"),
            Self::Param(Param::Fresh(number)) => write!(f, "_var{number}"),
            _ => f.write_str(self.runtime_name()),
        }?;
        let parts = self.parts();
        if parts.is_empty() {
            return Ok(());
        }
        for (index, part) in parts.iter().enumerate() {
            f.write_str(if index == 0 { "(" } else { ", " })?;
            part.write(f, names)?;
        }
        f.write_str(")")
    }

    /// The type without what it borrows: objects keep their name only.
    fn detached(&self) -> Ty<'static> {
        match self {
            Self::Error => Ty::Error,
            Self::Dyn => Ty::Dyn,
            Self::Null => Ty::Null,
            Self::Bool => Ty::Bool,
            Self::Int => Ty::Int,
            Self::Uint => Ty::Uint,
            Self::Double => Ty::Double,
            Self::String => Ty::String,
            Self::Bytes => Ty::Bytes,
            Self::Timestamp => Ty::Timestamp,
            Self::Duration => Ty::Duration,
            Self::Param(param) => Ty::Param(*param),
            Self::Object(object) => Ty::Object(Object {
                name: Arc::clone(&object.name),
                fields: Fields::Hidden,
            }),
            Self::Compound(head, parts) => {
                Ty::compound(*head, parts.types.iter().map(Self::detached).collect())
            }
        }
    }
}

impl Ty<'static> {
    fn as_variable(&self) -> Self {
        match self {
            Self::Compound(head @ (Head::List | Head::Map), parts) => {
                Self::compound(*head, parts.types.iter().map(Self::as_variable).collect())
            }
            Self::Error | Self::Param(_) | Self::Object(_) | Self::Compound(..) => Self::Dyn,
            scalar => scalar.clone(),
        }
    }
}

/// As the checker's messages write a type.
impl fmt::Display for Ty<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write(f, Names::Checked)
    }
}

impl<'s> Object<'s> {
    pub fn field(&self, name: &str) -> Field<'s> {
        let found = match &self.fields {
            // A field a reserved word names goes by the name the schema has for it as well.
            Fields::Schema(schema) => schema
                .field(name)
                .or_else(|| schema.field(&reserved::declared(name)?))
                .map(|field| Ty::of_schema(field.schema(), format!("{}.{name}", self.name))),
            Fields::Declared(fields) => fields
                .iter()
                .find(|(known, _)| *known == name)
                .map(|(_, sig)| sig.ty()),
            // The last one of a name is in force.
            Fields::Named(fields) => fields
                .iter()
                .rev()
                .find(|(known, _)| known == name)
                .map(|(_, ty)| ty.clone()),
            Fields::Open => Some(Ty::Dyn),
            Fields::Hidden => return Field::Unresolved,
        };
        found.map_or(Field::Undefined, Field::Of)
    }
}

/// A type as declarations spell it.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Sig {
    Dyn,
    #[cfg(test)]
    Null,
    Bool,
    Int,
    Uint,
    Double,
    String,
    Bytes,
    Timestamp,
    Duration,
    /// The type parameters of a function.
    A,
    B,
    T,
    List(&'static Sig),
    Map(&'static Sig, &'static Sig),
    Type(&'static Sig),
    Optional(&'static Sig),
    Opaque(&'static str),
    /// An object whose fields are not declared.
    Hidden(&'static str),
    Object(&'static str, &'static [(&'static str, Sig)]),
}

impl Sig {
    pub fn ty<'s>(&self) -> Ty<'s> {
        let object = |name: &str, fields| {
            Ty::Object(Object {
                name: Arc::from(name),
                fields,
            })
        };
        match self {
            Self::Dyn => Ty::Dyn,
            #[cfg(test)]
            Self::Null => Ty::Null,
            Self::Bool => Ty::Bool,
            Self::Int => Ty::Int,
            Self::Uint => Ty::Uint,
            Self::Double => Ty::Double,
            Self::String => Ty::String,
            Self::Bytes => Ty::Bytes,
            Self::Timestamp => Ty::Timestamp,
            Self::Duration => Ty::Duration,
            Self::A => Ty::Param(Param::Declared("A")),
            Self::B => Ty::Param(Param::Declared("B")),
            Self::T => Ty::Param(Param::Declared("T")),
            Self::List(items) => Ty::list(items.ty()),
            Self::Map(keys, values) => Ty::map(keys.ty(), values.ty()),
            Self::Type(of) => Ty::type_of(of.ty()),
            Self::Optional(of) => Ty::optional(of.ty()),
            Self::Opaque(name) => Ty::compound(Head::Opaque(name), Vec::new()),
            Self::Hidden(name) => object(name, Fields::Hidden),
            Self::Object(name, fields) => object(name, Fields::Declared(fields)),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use v8s_api::schema::OwnedSchema;

    use super::*;

    fn field<'s>(ty: &Ty<'s>, name: &str) -> Ty<'s> {
        let Ty::Object(object) = ty else {
            panic!("{ty} is not an object");
        };
        match object.field(name) {
            Field::Of(ty) => ty,
            Field::Undefined | Field::Unresolved => panic!("{ty} has no field {name}"),
        }
    }

    #[test]
    fn a_schema_gives_the_type_upstream_declares_for_it() {
        let owned = OwnedSchema::from_openapi(&json!({"type": "object", "properties": {
            "port": {"x-kubernetes-int-or-string": true},
            "names": {"type": "array", "items": {"type": "string"}},
            "limits": {"type": "object", "additionalProperties": {"type": "integer"}},
            "ratio": {"type": "number"},
            "on": {"type": "boolean"},
            "raw": {"type": "string", "format": "byte"},
            "at": {"type": "string", "format": "date-time"},
            "day": {"type": "string", "format": "date"},
            "wait": {"type": "string", "format": "duration"},
            "address": {"type": "string", "format": "ipv4"},
            "rules": {"type": "array", "items": {"type": "object", "properties": {
                "weight": {"type": "integer", "format": "int32"},
            }}},
            "sets": {"type": "object", "additionalProperties": {"type": "object"}},
            "empty": {"type": "object"},
        }}))
        .unwrap();
        let root = Ty::of_schema(owned.root(), "self".to_owned());
        for (name, ty) in [
            ("port", "dyn"),
            ("names", "list(string)"),
            ("limits", "map(string, int)"),
            ("ratio", "double"),
            ("on", "bool"),
            ("raw", "bytes"),
            ("at", "timestamp"),
            ("day", "timestamp"),
            ("wait", "duration"),
            ("address", "string"),
            ("rules", "list(self.rules.@idx)"),
            ("sets", "map(string, self.sets.@elem)"),
            ("empty", "self.empty"),
        ] {
            assert_eq!(field(&root, name).to_string(), ty, "{name}");
        }
        let rule = field(&root, "rules").parts()[0].clone();
        assert_eq!(field(&rule, "weight"), Ty::Int);
        let Ty::Object(object) = &rule else {
            panic!("{rule} is not an object");
        };
        assert!(matches!(object.field("nope"), Field::Undefined));
    }

    #[test]
    fn a_result_is_named_as_values_are() {
        let ty = Ty::map(Ty::String, Ty::list(Ty::Timestamp));
        assert_eq!(ty.to_string(), "map(string, list(timestamp))");
        let result = ResultType::of(&ty);
        assert!(result.is("map(string, list(google.protobuf.Timestamp))"));
        assert!(ResultType::of(&Ty::Null).is("null_type"));
        assert!(ResultType::default().is("dyn"));
    }

    #[test]
    fn a_variable_keeps_scalars_and_what_holds_them() {
        let variable = |ty: Ty<'static>| ResultType::of(&ty).of_variable().to_string();
        assert_eq!(variable(Ty::Int), "int");
        assert_eq!(variable(Ty::list(Ty::String)), "list(string)");
        assert_eq!(variable(Ty::optional(Ty::Int)), "dyn");
        assert_eq!(variable(Ty::list(Ty::open_object("Object"))), "list(dyn)");
        assert_eq!(variable(Ty::type_of(Ty::Int)), "dyn");
    }

    #[test]
    fn a_type_has_a_largest_size() {
        let mut ty = Ty::Int;
        for _ in 0..200 {
            ty = Ty::map(ty.clone(), ty);
        }
        assert!(ty.weight() <= MAX_WEIGHT);
    }
}
