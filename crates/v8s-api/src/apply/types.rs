//! The view of a schema that field ownership works on: every value is a
//! scalar, a list or a map, a node may allow several of the three, and lists
//! and maps are either owned as a whole or by element.

use serde_json::Value;

use crate::schema::{Field, Kind, ListType, Schema, Tables};

/// The type of a value.
#[derive(Clone, Copy)]
pub(crate) enum TypeRef<'a> {
    /// No type: nothing is valid here.
    Empty,
    /// Free-form content owned field by field.
    Deduced,
    /// Free-form content owned as a whole.
    UntypedAtomic,
    Scalar(Scalar),
    Table(TableRef<'a>),
    #[cfg(test)]
    Test(&'a test::Schema, &'a test::TypeRef),
}

#[derive(Clone, Copy)]
pub(crate) struct TableRef<'a> {
    schema: Schema<'a>,
    /// The field holding the value, for its patch strategy.
    field: Option<Field<'a>>,
    /// An enclosing node keeps unknown fields.
    preserve: bool,
    /// The value is a whole object with type and object metadata.
    resource: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scalar {
    Numeric,
    String,
    Boolean,
    Untyped,
}

#[derive(Clone)]
pub(crate) struct Atom<'a> {
    pub scalar: Option<Scalar>,
    pub list: Option<ListAtom<'a>>,
    pub map: Option<MapAtom<'a>>,
}

#[derive(Clone)]
pub(crate) struct ListAtom<'a> {
    pub elem: TypeRef<'a>,
    /// Elements are owned one by one, found by key fields or by value.
    pub associative: bool,
    pub keys: Vec<&'a str>,
}

#[derive(Clone)]
pub(crate) struct MapAtom<'a> {
    fields: Fields<'a>,
    /// The type of keys that are not declared fields.
    pub elem: TypeRef<'a>,
    pub atomic: bool,
}

#[derive(Clone, Copy)]
enum Fields<'a> {
    None,
    Table(TableRef<'a>),
    #[cfg(test)]
    Test(&'a test::Schema, &'a [test::StructField]),
}

fn object_meta() -> Option<Schema<'static>> {
    Tables::builtin()
        .kind("meta.k8s.io", "v1", "PartialObjectMetadata")?
        .child("metadata")
}

const UNTYPED_ATOMIC: Atom<'static> = Atom {
    scalar: Some(Scalar::Untyped),
    list: Some(ListAtom {
        elem: TypeRef::UntypedAtomic,
        associative: false,
        keys: Vec::new(),
    }),
    map: Some(MapAtom {
        fields: Fields::None,
        elem: TypeRef::UntypedAtomic,
        atomic: true,
    }),
};

const DEDUCED: Atom<'static> = Atom {
    scalar: Some(Scalar::Untyped),
    list: Some(ListAtom {
        elem: TypeRef::UntypedAtomic,
        associative: false,
        keys: Vec::new(),
    }),
    map: Some(MapAtom {
        fields: Fields::None,
        elem: TypeRef::Deduced,
        atomic: false,
    }),
};

impl<'a> TypeRef<'a> {
    /// The type of whole objects that `schema` describes. A schema without a
    /// definition name is that of a custom resource, whose type and object
    /// metadata the schema leaves out.
    pub(crate) fn object(schema: Schema<'a>) -> Self {
        Self::Table(TableRef {
            schema,
            field: None,
            preserve: false,
            resource: schema.name().is_empty(),
        })
    }

    /// The name of a named type, for messages.
    pub(crate) fn name(self) -> Option<&'a str> {
        match self {
            #[cfg(test)]
            Self::Test(_, reference) => reference.named_type.as_deref(),
            _ => None,
        }
    }

    /// What the type allows; `None` if it names a type that does not exist.
    pub(crate) fn resolve(self) -> Option<Atom<'a>> {
        match self {
            Self::Empty => Some(Atom {
                scalar: None,
                list: None,
                map: None,
            }),
            Self::Deduced => Some(DEDUCED),
            Self::UntypedAtomic => Some(UNTYPED_ATOMIC),
            Self::Scalar(scalar) => Some(Atom {
                scalar: Some(scalar),
                list: None,
                map: None,
            }),
            Self::Table(table) => Some(table.resolve()),
            #[cfg(test)]
            Self::Test(schema, reference) => schema.resolve(reference),
        }
    }

    /// Whether this is free-form content owned field by field, or an
    /// anonymous type that allows any scalar.
    pub(crate) fn is_untyped_deduced(self) -> bool {
        match self {
            Self::Deduced => true,
            Self::Empty | Self::UntypedAtomic => false,
            Self::Scalar(scalar) => scalar == Scalar::Untyped,
            Self::Table(table) => {
                table.schema.name().is_empty() && table.resolve().scalar == Some(Scalar::Untyped)
            }
            #[cfg(test)]
            Self::Test(_, reference) => match &reference.named_type {
                Some(name) => name == "__untyped_deduced_",
                None => reference.inlined.scalar.as_deref() == Some("untyped"),
            },
        }
    }

    pub(crate) fn is_empty(self) -> bool {
        match self {
            Self::Empty => true,
            #[cfg(test)]
            Self::Test(_, reference) => reference.is_empty(),
            _ => false,
        }
    }
}

impl<'a> TableRef<'a> {
    fn child(self, schema: Schema<'a>, field: Option<Field<'a>>) -> TypeRef<'a> {
        TypeRef::Table(TableRef {
            schema,
            field,
            preserve: self.preserve,
            resource: false,
        })
    }

    /// The same node with what its own schema says about unknown fields and
    /// embedded objects taken in. A definition starts afresh.
    fn entered(self) -> Self {
        let inherited = self.preserve && self.schema.name().is_empty();
        let declared = !matches!(self.schema.kind(), Kind::RawExtension | Kind::Any)
            && self.schema.preserve_unknown_fields();
        Self {
            preserve: inherited || declared,
            resource: self.resource || self.schema.embedded_resource(),
            ..self
        }
    }

    fn resolve(self) -> Atom<'a> {
        let node = self.entered();
        let scalar = |scalar| Atom {
            scalar: Some(scalar),
            list: None,
            map: None,
        };
        match self.schema.kind() {
            Kind::RawExtension => UNTYPED_ATOMIC,
            Kind::Bool => scalar(Scalar::Boolean),
            Kind::Int32 | Kind::Int64 | Kind::Double => scalar(Scalar::Numeric),
            Kind::Bytes => scalar(Scalar::String),
            Kind::String => match self.schema.validation().format() {
                None | Some("" | "byte") => scalar(Scalar::String),
                Some(_) => scalar(Scalar::Untyped),
            },
            Kind::Quantity | Kind::Time | Kind::MicroTime => scalar(Scalar::Untyped),
            Kind::Struct | Kind::Map => Atom {
                scalar: None,
                list: None,
                map: Some(node.map(true)),
            },
            Kind::List => Atom {
                scalar: None,
                list: Some(node.list()),
                map: None,
            },
            Kind::Untyped => Atom {
                scalar: Some(Scalar::Untyped),
                list: Some(node.list()),
                map: Some(node.map(true)),
            },
            Kind::Any
            | Kind::IntOrString
            | Kind::SchemaOrBool
            | Kind::SchemaOrArray
            | Kind::SchemaOrStringArray => Atom {
                scalar: Some(Scalar::Untyped),
                list: Some(ListAtom {
                    elem: TypeRef::UntypedAtomic,
                    associative: false,
                    keys: Vec::new(),
                }),
                map: Some(node.map(false)),
            },
        }
    }

    fn list(self) -> ListAtom<'a> {
        let elem = match self.schema.items() {
            Some(items) => self.child(items, None),
            None => TypeRef::UntypedAtomic,
        };
        let (associative, keys) = if self.schema.list_type_declared() {
            match self.schema.list_type() {
                ListType::Atomic => (false, Vec::new()),
                ListType::Set => (true, Vec::new()),
                ListType::Map => (true, self.schema.list_map_keys().collect()),
            }
        } else {
            match self.field {
                Some(field) if field.patch_merge() => {
                    (true, field.patch_merge_key().into_iter().collect())
                }
                _ => (false, Vec::new()),
            }
        };
        ListAtom {
            elem,
            associative,
            keys,
        }
    }

    /// `described` is false for a node whose schema describes something else
    /// than its own JSON objects.
    fn map(self, described: bool) -> MapAtom<'a> {
        let declared = described && (self.resource || self.schema.fields().len() != 0);
        let elem = match self.schema.additional().filter(|_| described) {
            Some(additional) if is_blank(additional) => TypeRef::Deduced,
            Some(additional) => self.child(additional, None),
            None if self.preserve || !declared => TypeRef::Deduced,
            None => TypeRef::Empty,
        };
        MapAtom {
            fields: if declared {
                Fields::Table(self)
            } else {
                Fields::None
            },
            elem,
            atomic: described && self.schema.atomic(),
        }
    }

    fn field(self, name: &str) -> Option<TypeRef<'a>> {
        if self.resource {
            match name {
                "apiVersion" | "kind" => return Some(TypeRef::Scalar(Scalar::String)),
                "metadata" => {
                    return Some(match object_meta() {
                        Some(schema) => TypeRef::object(schema),
                        None => TypeRef::Deduced,
                    });
                }
                _ => {}
            }
        }
        let field = self.schema.field(name)?;
        Some(self.child(field.schema(), Some(field)))
    }
}

/// A schema that says nothing at all.
fn is_blank(schema: Schema<'_>) -> bool {
    schema.kind() == Kind::Untyped
        && schema.name().is_empty()
        && schema.fields().len() == 0
        && schema.items().is_none()
        && schema.additional().is_none()
        && !schema.preserve_unknown_fields()
}

impl<'a> MapAtom<'a> {
    /// The type of the declared field `name`.
    pub(crate) fn field(&self, name: &str) -> Option<TypeRef<'a>> {
        match self.fields {
            Fields::None => None,
            Fields::Table(table) => table.field(name),
            #[cfg(test)]
            Fields::Test(schema, fields) => fields
                .iter()
                .find(|field| field.name == name)
                .map(|field| TypeRef::Test(schema, &field.field_type)),
        }
    }

    /// The default of the declared field `name`.
    pub(crate) fn field_default(&self, name: &str) -> Option<Value> {
        match self.fields {
            Fields::None => None,
            Fields::Table(table) => serde_json::from_str(table.schema.field(name)?.default()?).ok(),
            #[cfg(test)]
            Fields::Test(_, fields) => fields
                .iter()
                .find(|field| field.name == name)
                .and_then(|field| field.default.clone())
                .filter(|default| !default.is_null()),
        }
    }

    /// The type of the value under `name`: the declared field's, else that
    /// of undeclared keys.
    pub(crate) fn child(&self, name: &str) -> TypeRef<'a> {
        self.field(name).unwrap_or(self.elem)
    }

    pub(crate) fn has_fields(&self) -> bool {
        match self.fields {
            Fields::None => false,
            Fields::Table(_) => true,
            #[cfg(test)]
            Fields::Test(_, fields) => !fields.is_empty(),
        }
    }
}

impl Atom<'_> {
    /// The atom narrowed to the kind of `value`, where it allows that kind.
    pub(crate) fn deduce(mut self, value: Option<&Value>) -> Self {
        match value {
            Some(Value::Bool(_) | Value::Number(_) | Value::String(_)) if self.scalar.is_some() => {
                self.list = None;
                self.map = None;
            }
            Some(Value::Array(_)) if self.list.is_some() => {
                self.scalar = None;
                self.map = None;
            }
            Some(Value::Object(_)) if self.map.is_some() => {
                self.scalar = None;
                self.list = None;
            }
            _ => {}
        }
        self
    }

    /// Which of the three kinds the atom allows.
    pub(crate) fn shape(&self) -> (bool, bool, bool) {
        (
            self.scalar.is_some(),
            self.list.is_some(),
            self.map.is_some(),
        )
    }
}

/// Schemas written the way the reference implementation's tests write them.
#[cfg(test)]
pub(crate) mod test {
    use serde::Deserialize;
    use serde_json::Value;

    use super::{Atom as Resolved, Fields, ListAtom, MapAtom, Scalar};

    #[derive(Deserialize, Default, PartialEq)]
    #[serde(default, rename_all = "camelCase")]
    pub(crate) struct Schema {
        pub types: Vec<TypeDef>,
    }

    #[derive(Deserialize, PartialEq)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct TypeDef {
        pub name: String,
        #[serde(flatten)]
        pub atom: Atom,
    }

    #[derive(Deserialize, Default, PartialEq)]
    #[serde(default, rename_all = "camelCase")]
    pub(crate) struct Atom {
        pub scalar: Option<String>,
        pub list: Option<Box<List>>,
        pub map: Option<Box<Map>>,
    }

    #[derive(Deserialize, Default, PartialEq)]
    #[serde(default, rename_all = "camelCase")]
    pub(crate) struct TypeRef {
        pub named_type: Option<String>,
        #[serde(flatten)]
        pub inlined: Atom,
        pub element_relationship: Option<String>,
    }

    #[derive(Deserialize, Default, PartialEq)]
    #[serde(default, rename_all = "camelCase")]
    pub(crate) struct List {
        pub element_type: TypeRef,
        pub element_relationship: String,
        pub keys: Vec<String>,
    }

    #[derive(Deserialize, Default, PartialEq)]
    #[serde(default, rename_all = "camelCase")]
    pub(crate) struct Map {
        pub fields: Vec<StructField>,
        pub element_type: TypeRef,
        pub element_relationship: String,
    }

    #[derive(Deserialize, PartialEq)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct StructField {
        pub name: String,
        #[serde(rename = "type")]
        pub field_type: TypeRef,
        #[serde(default)]
        pub default: Option<Value>,
    }

    impl TypeRef {
        pub(crate) fn is_empty(&self) -> bool {
            self.named_type.is_none()
                && self.element_relationship.is_none()
                && self.inlined.scalar.is_none()
                && self.inlined.list.is_none()
                && self.inlined.map.is_none()
        }
    }

    impl Schema {
        pub(crate) fn resolve<'a>(&'a self, reference: &'a TypeRef) -> Option<Resolved<'a>> {
            let atom = match &reference.named_type {
                Some(name) => &self.types.iter().find(|def| &def.name == name)?.atom,
                None => &reference.inlined,
            };
            let mut resolved = Resolved {
                scalar: atom.scalar.as_deref().map(|scalar| match scalar {
                    "numeric" => Scalar::Numeric,
                    "string" => Scalar::String,
                    "boolean" => Scalar::Boolean,
                    _ => Scalar::Untyped,
                }),
                list: atom.list.as_deref().map(|list| ListAtom {
                    elem: super::TypeRef::Test(self, &list.element_type),
                    associative: list.element_relationship == "associative",
                    keys: list.keys.iter().map(String::as_str).collect(),
                }),
                map: atom.map.as_deref().map(|map| MapAtom {
                    fields: Fields::Test(self, &map.fields),
                    elem: super::TypeRef::Test(self, &map.element_type),
                    atomic: map.element_relationship == "atomic",
                }),
            };
            if let Some(relationship) = reference.element_relationship.as_deref() {
                if let Some(map) = &mut resolved.map {
                    map.atomic = relationship == "atomic";
                } else if let Some(list) = &mut resolved.list {
                    list.associative = relationship == "associative";
                } else {
                    return None;
                }
            }
            Some(resolved)
        }
    }
}
