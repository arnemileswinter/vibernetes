//! Schema tables: the one description of every resource type, built-in or
//! custom, that decoding, pruning, defaulting, validation, patch, apply and
//! protobuf transcoding are driven by.
//!
//! A [`Tables`] value is a set of immutable records. The built-in set is
//! static data generated at build time ([`Tables::builtin`]); a
//! CustomResourceDefinition version produces one at run time
//! ([`OwnedSchema::from_openapi`]). Consumers navigate either through [`Schema`]
//! cursors and never see the difference.

mod builder;
mod builtin;
mod correlate;
mod default;
mod format;
mod prune;
mod strict;
mod table;
mod typed;
mod validate;

use serde_json::Value;

pub use builder::SchemaError;
pub use builtin::{Group, GroupVersion, Resource};
pub use correlate::Correlated;
pub use default::{DefaultsTooLarge, apply_defaults, prune_nulls};
pub use format::known_format;
pub use prune::{prune, prune_metadata};
pub use strict::{StrictError, strict_errors};
pub use table::{Kind, ListType, ProtoType, Tables};
pub use typed::{Floats, find_untyped, fit_metadata_numbers, fit_numbers};
pub use validate::{
    compiled_pattern, validate, validate_embedded_meta, validate_lists, validate_resources,
    validate_update,
};

use table::{Extra, NONE, Span, Str, field_flags, node_flags};

/// A schema built at run time, with the table that holds it.
#[derive(Clone, Debug)]
pub struct OwnedSchema {
    tables: Tables,
    root: u32,
}

impl OwnedSchema {
    /// Builds the table for one self-contained OpenAPI v3 schema, such as the
    /// structural schema of a CustomResourceDefinition version.
    ///
    /// # Errors
    ///
    /// The schema uses `$ref`, an unknown type, or a keyword with a value of
    /// the wrong JSON type.
    pub fn from_openapi(schema: &Value) -> Result<Self, SchemaError> {
        let mut builder = builder::Builder::new();
        let root = builder.schema(schema)?;
        Ok(Self {
            tables: builder.finish(),
            root,
        })
    }

    /// Builds the table for the definition `root` of `definitions`, whose
    /// schemas may refer to each other.
    #[cfg(test)]
    pub(crate) fn from_definitions(
        definitions: &serde_json::Map<String, Value>,
        root: &str,
        special: builder::SpecialKinds,
    ) -> Result<Self, SchemaError> {
        let mut builder = builder::Builder::with_definitions(definitions, special);
        let root = builder.definition(root)?;
        Ok(Self {
            tables: builder.finish(),
            root,
        })
    }

    /// The schema this was built from.
    #[must_use]
    pub fn root(&self) -> Schema<'_> {
        Schema {
            t: &self.tables,
            id: self.root,
        }
    }
}

impl Tables {
    fn strs(&self, span: Span) -> impl ExactSizeIterator<Item = &str> + Clone {
        self.lists[span.range()].iter().map(|s| self.str(*s))
    }

    fn opt(&self, s: Str) -> Option<&str> {
        (s.len != 0).then(|| self.str(s))
    }
}

/// A node of a schema table.
#[derive(Clone, Copy)]
pub struct Schema<'a> {
    t: &'a Tables,
    id: u32,
}

impl PartialEq for Schema<'_> {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.t, other.t) && self.id == other.id
    }
}

impl std::fmt::Debug for Schema<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Schema({:?} {:?})", self.kind(), self.name())
    }
}

impl<'a> Schema<'a> {
    fn node(self) -> &'a table::Node {
        &self.t.nodes[self.id as usize]
    }

    fn at(self, id: u32) -> Option<Self> {
        (id != NONE).then_some(Self { t: self.t, id })
    }

    fn extra(self) -> &'a Extra {
        match self.node().extra {
            NONE => &Extra::EMPTY,
            id => &self.t.extras[id as usize],
        }
    }

    fn flag(self, flag: u8) -> bool {
        self.node().flags & flag != 0
    }

    pub(crate) fn tables(self) -> &'a Tables {
        self.t
    }

    #[must_use]
    pub fn kind(self) -> Kind {
        self.node().kind
    }

    /// The OpenAPI definition name (`io.k8s.api.core.v1.Pod`), or `""` for an
    /// anonymous node. The protobuf message of a definition is this name with
    /// the prefix `io.k8s.` replaced by `k8s.io.` and `-` by `_`.
    #[must_use]
    pub fn name(self) -> &'a str {
        self.t.str(self.node().name)
    }

    /// The node that describes this node's JSON objects: the schema inside a
    /// schema-or kind, else the node itself.
    pub(crate) fn object(self) -> Self {
        match self.kind() {
            Kind::SchemaOrBool | Kind::SchemaOrArray | Kind::SchemaOrStringArray => {
                self.at(self.node().elem).unwrap_or(self)
            }
            _ => self,
        }
    }

    /// The declared fields, sorted by JSON name. A schema-or kind has the
    /// fields of its schema.
    pub fn fields(self) -> impl ExactSizeIterator<Item = Field<'a>> {
        let t = self.t;
        t.fields[self.object().node().fields.range()]
            .iter()
            .map(move |f| Field { t, f })
    }

    /// The declared field with this JSON name.
    #[must_use]
    pub fn field(self, name: &str) -> Option<Field<'a>> {
        let fields = &self.t.fields[self.object().node().fields.range()];
        let at = fields
            .binary_search_by(|f| self.t.str(f.name).cmp(name))
            .ok()?;
        Some(Field {
            t: self.t,
            f: &fields[at],
        })
    }

    /// The declared fields that have a protobuf form, ordered by protobuf
    /// path.
    pub(crate) fn proto_fields(self) -> ProtoFields<'a> {
        let span = self.node().fields.range();
        let fields = &self.t.fields[span.clone()];
        let order = &self.t.proto_order()[span];
        let len = order.partition_point(|at| fields[usize::from(*at)].proto_path[0] != 0);
        ProtoFields {
            t: self.t,
            fields,
            order: &order[..len],
        }
    }

    /// The schema of array elements.
    #[must_use]
    pub fn items(self) -> Option<Self> {
        match self.kind() {
            Kind::List | Kind::Untyped | Kind::SchemaOrArray => self.at(self.node().elem),
            _ => None,
        }
    }

    /// The schema for values of object keys that are not declared fields:
    /// the value schema of a map.
    #[must_use]
    pub fn additional(self) -> Option<Self> {
        match self.kind() {
            Kind::Struct | Kind::Map => self.at(self.node().elem),
            Kind::Untyped => self.at(self.extra().additional),
            _ => None,
        }
    }

    /// Whether JSON objects of this node have declared or map keys, as
    /// opposed to a node whose values are not objects or are free-form.
    #[must_use]
    pub fn describes_objects(self) -> bool {
        matches!(self.object().kind(), Kind::Struct | Kind::Map)
    }

    /// The schema of the value under `key` in an object: the declared field,
    /// else the map value schema.
    #[must_use]
    pub fn child(self, key: &str) -> Option<Self> {
        self.field(key)
            .map(Field::schema)
            .or_else(|| self.additional())
    }

    /// Merge semantics of a list. A list that declares none is atomic.
    #[must_use]
    pub fn list_type(self) -> ListType {
        self.node().list_type
    }

    /// Whether the list declares `x-kubernetes-list-type`.
    #[must_use]
    pub fn list_type_declared(self) -> bool {
        self.flag(node_flags::LIST_TYPE_DECLARED)
    }

    /// Key field names of a map-type list.
    pub fn list_map_keys(self) -> impl ExactSizeIterator<Item = &'a str> + Clone {
        self.t.strs(self.node().keys)
    }

    /// The key of a map-type list element: its value for every key field,
    /// taking the field's default where the element omits it. `None` if a
    /// key field is neither present nor defaulted.
    #[must_use]
    pub fn list_map_key(self, element: &Value) -> Option<Vec<Value>> {
        let items = self.items()?;
        self.list_map_keys()
            .map(|key| match element.get(key) {
                Some(value) => Some(value.clone()),
                None => serde_json::from_str(items.field(key)?.default()?).ok(),
            })
            .collect()
    }

    /// Struct or map that server-side apply replaces as a whole.
    #[must_use]
    pub fn atomic(self) -> bool {
        self.flag(node_flags::ATOMIC)
    }

    #[must_use]
    pub fn nullable(self) -> bool {
        self.flag(node_flags::NULLABLE)
    }

    /// Unknown fields below this node are kept by pruning.
    #[must_use]
    pub fn preserve_unknown_fields(self) -> bool {
        self.flag(node_flags::PRESERVE_UNKNOWN)
            || matches!(self.kind(), Kind::RawExtension | Kind::Any)
    }

    /// The value is a complete object with `apiVersion`, `kind` and
    /// `metadata`.
    #[must_use]
    pub fn embedded_resource(self) -> bool {
        self.flag(node_flags::EMBEDDED_RESOURCE)
    }

    /// Default of a list element or map value, as JSON text.
    #[must_use]
    pub fn item_default(self) -> Option<&'a str> {
        self.t.opt(self.extra().elem_default)
    }

    /// Required field names, declared or not.
    pub fn required(self) -> impl Iterator<Item = &'a str> {
        self.fields()
            .filter(|f| f.required())
            .map(Field::name)
            .chain(self.t.strs(self.extra().required))
    }

    /// Value constraints.
    #[must_use]
    pub fn validation(self) -> Validation<'a> {
        Validation {
            schema: self,
            extra: self.extra(),
        }
    }

    /// The unions among the fields of a struct.
    pub fn unions(self) -> impl ExactSizeIterator<Item = Union<'a>> {
        self.t.unions[self.extra().unions.range()]
            .iter()
            .map(move |u| Union { t: self.t, u })
    }
}

/// The fields of a struct in protobuf order.
#[derive(Clone, Copy)]
pub(crate) struct ProtoFields<'a> {
    t: &'a Tables,
    fields: &'a [table::Field],
    order: &'a [u16],
}

impl<'a> ProtoFields<'a> {
    pub(crate) fn len(self) -> usize {
        self.order.len()
    }

    pub(crate) fn get(self, at: usize) -> Field<'a> {
        Field {
            t: self.t,
            f: &self.fields[usize::from(self.order[at])],
        }
    }

    /// The path of the field at `at`, zero-terminated.
    pub(crate) fn path(self, at: usize) -> [u8; 3] {
        self.fields[usize::from(self.order[at])].proto_path
    }
}

/// How a field maps to protobuf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proto<'a> {
    /// Field numbers from the enclosing message down to the field. More than
    /// one number means the field lives in nested messages that JSON inlines
    /// into the parent object; the last number is the field's own.
    pub path: &'a [u8],
    /// Wire encoding of the field, of one list element, or of one map value.
    pub ty: ProtoType,
    /// The list is not a repeated field but a message `{repeated items = 1}`.
    pub wrapped: bool,
    /// Omitted when unset. A field that is not optional is written even when
    /// it is zero or absent in JSON.
    pub optional: bool,
}

/// A declared field of a struct.
#[derive(Clone, Copy)]
pub struct Field<'a> {
    t: &'a Tables,
    f: &'a table::Field,
}

impl<'a> Field<'a> {
    fn flag(self, flag: u8) -> bool {
        self.f.flags & flag != 0
    }

    /// The JSON name.
    #[must_use]
    pub fn name(self) -> &'a str {
        self.t.str(self.f.name)
    }

    #[must_use]
    pub fn schema(self) -> Schema<'a> {
        Schema {
            t: self.t,
            id: self.f.node,
        }
    }

    #[must_use]
    pub fn required(self) -> bool {
        self.flag(field_flags::REQUIRED)
    }

    /// The default as JSON text. In built-in types this is the zero value of
    /// a field that is always serialised; in custom resources it is the
    /// declared default.
    #[must_use]
    pub fn default(self) -> Option<&'a str> {
        self.t.opt(self.f.default)
    }

    /// `None` for fields without a protobuf form (`apiVersion` and `kind`,
    /// and every field of a custom resource).
    #[must_use]
    pub fn proto(self) -> Option<Proto<'a>> {
        let len = self
            .f
            .proto_path
            .iter()
            .position(|tag| *tag == 0)
            .unwrap_or(3);
        (len != 0).then(|| Proto {
            path: &self.f.proto_path[..len],
            ty: self.f.proto,
            wrapped: self.flag(field_flags::PROTO_WRAPPED),
            optional: self.flag(field_flags::PROTO_OPTIONAL),
        })
    }

    /// Strategic merge patch merges this field (`patchStrategy: merge`).
    #[must_use]
    pub fn patch_merge(self) -> bool {
        self.flag(field_flags::PATCH_MERGE)
    }

    /// Strategic merge patch replaces this field (`patchStrategy: replace`).
    #[must_use]
    pub fn patch_replace(self) -> bool {
        self.flag(field_flags::PATCH_REPLACE)
    }

    /// `patchStrategy: retainKeys`.
    #[must_use]
    pub fn patch_retain_keys(self) -> bool {
        self.flag(field_flags::PATCH_RETAIN_KEYS)
    }

    /// Strategic merge patch key of a list of objects.
    #[must_use]
    pub fn patch_merge_key(self) -> Option<&'a str> {
        self.t.opt(self.f.merge_key)
    }
}

/// Value constraints of a node. Built-in types have none; their rules are
/// code.
#[derive(Clone, Copy)]
pub struct Validation<'a> {
    schema: Schema<'a>,
    extra: &'a Extra,
}

impl<'a> Validation<'a> {
    #[must_use]
    pub fn maximum(self) -> Option<(f64, bool)> {
        self.extra
            .maximum
            .map(|m| (m, self.extra.exclusive_maximum))
    }

    #[must_use]
    pub fn minimum(self) -> Option<(f64, bool)> {
        self.extra
            .minimum
            .map(|m| (m, self.extra.exclusive_minimum))
    }

    #[must_use]
    pub fn multiple_of(self) -> Option<f64> {
        self.extra.multiple_of
    }

    #[must_use]
    pub fn max_length(self) -> Option<i64> {
        self.extra.max_length
    }

    #[must_use]
    pub fn min_length(self) -> Option<i64> {
        self.extra.min_length
    }

    #[must_use]
    pub fn max_items(self) -> Option<i64> {
        self.extra.max_items
    }

    #[must_use]
    pub fn min_items(self) -> Option<i64> {
        self.extra.min_items
    }

    #[must_use]
    pub fn max_properties(self) -> Option<i64> {
        self.extra.max_properties
    }

    #[must_use]
    pub fn min_properties(self) -> Option<i64> {
        self.extra.min_properties
    }

    #[must_use]
    pub fn unique_items(self) -> bool {
        self.extra.unique_items
    }

    #[must_use]
    pub fn pattern(self) -> Option<&'a str> {
        self.schema.t.opt(self.extra.pattern)
    }

    #[must_use]
    pub fn format(self) -> Option<&'a str> {
        self.schema.t.opt(self.extra.format)
    }

    /// Allowed values as JSON texts; empty if any value is allowed.
    pub fn enumeration(self) -> impl ExactSizeIterator<Item = &'a str> + Clone {
        self.schema.t.strs(self.extra.enums)
    }

    fn subs(self, span: Span) -> impl ExactSizeIterator<Item = Schema<'a>> {
        let t = self.schema.t;
        t.subs[span.range()]
            .iter()
            .map(move |id| Schema { t, id: *id })
    }

    pub fn all_of(self) -> impl ExactSizeIterator<Item = Schema<'a>> {
        self.subs(self.extra.all_of)
    }

    pub fn any_of(self) -> impl ExactSizeIterator<Item = Schema<'a>> {
        self.subs(self.extra.any_of)
    }

    pub fn one_of(self) -> impl ExactSizeIterator<Item = Schema<'a>> {
        self.subs(self.extra.one_of)
    }

    #[must_use]
    pub fn none_of(self) -> Option<Schema<'a>> {
        self.schema.at(self.extra.not)
    }

    /// `x-kubernetes-validations` as JSON text.
    #[must_use]
    pub fn rules(self) -> Option<&'a str> {
        self.schema.t.opt(self.extra.validations)
    }
}

/// A set of fields of which at most one is set.
#[derive(Clone, Copy)]
pub struct Union<'a> {
    t: &'a Tables,
    u: &'a table::Union,
}

impl<'a> Union<'a> {
    /// The field naming the member that is set, if the union has one.
    #[must_use]
    pub fn discriminator(self) -> Option<&'a str> {
        self.t.opt(self.u.discriminator)
    }

    /// Member field names with their discriminator values.
    pub fn members(self) -> impl Iterator<Item = (&'a str, &'a str)> {
        let mut names = self.t.strs(self.u.members);
        std::iter::from_fn(move || Some((names.next()?, names.next()?)))
    }
}
