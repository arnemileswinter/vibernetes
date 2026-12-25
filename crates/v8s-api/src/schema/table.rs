//! The records a schema table is made of.
//!
//! Records refer to each other by index and to text by offset into one string
//! pool, never by pointer: the built-in tables are plain read-only data that
//! needs no relocation and no initialisation, and a table built at run time is
//! the same records in vectors. The build script compiles this file too and
//! writes the built-in tables with the `Debug` impls below, so every `Debug`
//! output here must be a valid Rust expression.

use std::borrow::Cow;
use std::fmt;
use std::sync::OnceLock;

/// Index value meaning "no record".
pub(crate) const NONE: u32 = u32::MAX;

/// A string in the pool.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Str {
    pub(crate) off: u32,
    pub(crate) len: u32,
}

impl Str {
    pub(crate) fn range(self) -> std::ops::Range<usize> {
        self.off as usize..(self.off + self.len) as usize
    }
}

/// A run of consecutive records in one of the arrays.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Span {
    pub(crate) start: u32,
    pub(crate) len: u32,
}

impl Span {
    pub(crate) fn range(self) -> std::ops::Range<usize> {
        self.start as usize..(self.start + self.len) as usize
    }
}

macro_rules! table_enum {
    ($(#[$doc:meta])* $name:ident { $($(#[$vdoc:meta])* $variant:ident,)+ }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $($(#[$vdoc])* $variant,)+
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    $(Self::$variant => f.write_str(concat!(stringify!($name), "::", stringify!($variant))),)+
                }
            }
        }
    };
}

table_enum!(
    /// What a schema node describes.
    Kind {
        /// No type constraint: a value-validation node of a custom resource
        /// schema, or a custom resource field without `type`.
        Untyped,
        /// JSON boolean.
        Bool,
        /// JSON integer in the int32 range.
        Int32,
        /// JSON integer in the int64 range.
        Int64,
        /// JSON number.
        Double,
        /// JSON string.
        String,
        /// Base64 in JSON, raw bytes in protobuf.
        Bytes,
        /// RFC 3339 string with second precision in JSON; message
        /// `{seconds = 1, nanos = 2}` in protobuf.
        Time,
        /// RFC 3339 string with microsecond precision in JSON; message
        /// `{seconds = 1, nanos = 2}` in protobuf.
        MicroTime,
        /// Quantity string (or number) in JSON; message `{string = 1}` in
        /// protobuf.
        Quantity,
        /// Integer or string in JSON; message
        /// `{type = 1, intVal = 2, strVal = 3}` in protobuf.
        IntOrString,
        /// A whole object of unknown type in JSON; message `{raw = 1}` holding
        /// its JSON bytes in protobuf.
        RawExtension,
        /// Any JSON value; message `{raw = 1}` holding its JSON bytes in
        /// protobuf.
        Any,
        /// A JSON schema or a boolean; message `{allows = 1, schema = 2}` in
        /// protobuf. The element is the schema node.
        SchemaOrBool,
        /// A JSON schema or an array of them; message
        /// `{schema = 1, jSONSchemas = 2}` in protobuf.
        SchemaOrArray,
        /// A JSON schema or an array of strings; message
        /// `{schema = 1, property = 2}` in protobuf.
        SchemaOrStringArray,
        /// JSON object with a fixed set of fields.
        Struct,
        /// JSON object with arbitrary keys and one element schema.
        Map,
        /// JSON array with one element schema.
        List,
    }
);

table_enum!(
    /// How a field is encoded on the protobuf wire. For a list this is the
    /// encoding of one element, for a map that of one value (keys are always
    /// strings).
    ProtoType {
        /// The type has no protobuf form.
        None,
        /// Varint 0 or 1.
        Bool,
        /// Varint, negative values sign-extended to ten bytes.
        Int32,
        /// Varint.
        Int64,
        /// Varint, unsigned.
        Uint32,
        /// Varint, unsigned.
        Uint64,
        /// Eight bytes, little endian.
        Double,
        /// Four bytes, little endian.
        Float,
        /// Length-delimited UTF-8.
        String,
        /// Length-delimited bytes.
        Bytes,
        /// Length-delimited message described by the field's schema.
        Message,
    }
);

table_enum!(
    /// Merge semantics of a list.
    ListType {
        /// Replaced as a whole. Also the semantics of a list that declares
        /// nothing.
        Atomic,
        /// Elements are scalars and unique.
        Set,
        /// Elements are objects identified by key fields.
        Map,
    }
);

pub(crate) mod node_flags {
    pub(crate) const NULLABLE: u8 = 1;
    pub(crate) const PRESERVE_UNKNOWN: u8 = 1 << 1;
    pub(crate) const EMBEDDED_RESOURCE: u8 = 1 << 2;
    /// Struct or map that is replaced as a whole (`x-kubernetes-map-type: atomic`).
    pub(crate) const ATOMIC: u8 = 1 << 3;
    /// The schema declares `x-kubernetes-list-type` explicitly.
    pub(crate) const LIST_TYPE_DECLARED: u8 = 1 << 4;
}

pub(crate) mod field_flags {
    pub(crate) const REQUIRED: u8 = 1;
    pub(crate) const PATCH_MERGE: u8 = 1 << 1;
    pub(crate) const PATCH_REPLACE: u8 = 1 << 2;
    pub(crate) const PATCH_RETAIN_KEYS: u8 = 1 << 3;
    /// In protobuf the list is wrapped in a message `{items = 1}`.
    pub(crate) const PROTO_WRAPPED: u8 = 1 << 4;
    /// The Go field is a pointer, slice or map: protobuf omits it when unset.
    /// Every other field is written even when it is zero.
    pub(crate) const PROTO_OPTIONAL: u8 = 1 << 5;
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Node {
    pub(crate) kind: Kind,
    pub(crate) flags: u8,
    pub(crate) list_type: ListType,
    /// Definition name (`io.k8s.api.core.v1.Pod`); empty for anonymous nodes.
    pub(crate) name: Str,
    /// Struct: its fields, sorted by JSON name.
    pub(crate) fields: Span,
    /// List and schema-or kinds: the element node. Struct and map: the node
    /// for values of keys that are not fields. Untyped: the node for array
    /// elements.
    pub(crate) elem: u32,
    /// Map-type list: the key field names, in `lists`.
    pub(crate) keys: Span,
    pub(crate) extra: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Field {
    pub(crate) name: Str,
    pub(crate) node: u32,
    pub(crate) flags: u8,
    pub(crate) proto: ProtoType,
    /// Protobuf field numbers from the enclosing message down to this field;
    /// zero ends the path. More than one number means the field sits in
    /// messages that JSON inlines into the parent.
    pub(crate) proto_path: [u8; 3],
    /// Strategic-merge-patch merge key; empty if none.
    pub(crate) merge_key: Str,
    /// Default as JSON text; empty if none.
    pub(crate) default: Str,
}

/// Constraints only few nodes have: value validation and unions.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Extra {
    pub(crate) maximum: Option<f64>,
    pub(crate) minimum: Option<f64>,
    pub(crate) exclusive_maximum: bool,
    pub(crate) exclusive_minimum: bool,
    pub(crate) multiple_of: Option<f64>,
    pub(crate) max_length: Option<i64>,
    pub(crate) min_length: Option<i64>,
    pub(crate) max_items: Option<i64>,
    pub(crate) min_items: Option<i64>,
    pub(crate) max_properties: Option<i64>,
    pub(crate) min_properties: Option<i64>,
    pub(crate) unique_items: bool,
    pub(crate) pattern: Str,
    pub(crate) format: Str,
    /// Default of a list element or map value as JSON text; empty if none.
    pub(crate) elem_default: Str,
    /// Required field names that are not among the node's fields, in `lists`.
    pub(crate) required: Span,
    /// Untyped node: the schema for values of keys that are not fields.
    pub(crate) additional: u32,
    /// Allowed values as JSON texts, in `lists`.
    pub(crate) enums: Span,
    /// Node ids in `subs`.
    pub(crate) all_of: Span,
    pub(crate) any_of: Span,
    pub(crate) one_of: Span,
    pub(crate) not: u32,
    /// In `unions`.
    pub(crate) unions: Span,
    /// `x-kubernetes-validations` as JSON text; empty if none.
    pub(crate) validations: Str,
}

impl Extra {
    pub(crate) const EMPTY: Self = Self {
        maximum: None,
        minimum: None,
        exclusive_maximum: false,
        exclusive_minimum: false,
        multiple_of: None,
        max_length: None,
        min_length: None,
        max_items: None,
        min_items: None,
        max_properties: None,
        min_properties: None,
        unique_items: false,
        pattern: Str { off: 0, len: 0 },
        format: Str { off: 0, len: 0 },
        elem_default: Str { off: 0, len: 0 },
        required: Span { start: 0, len: 0 },
        additional: NONE,
        enums: Span { start: 0, len: 0 },
        all_of: Span { start: 0, len: 0 },
        any_of: Span { start: 0, len: 0 },
        one_of: Span { start: 0, len: 0 },
        not: NONE,
        unions: Span { start: 0, len: 0 },
        validations: Str { off: 0, len: 0 },
    };
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Union {
    /// Discriminator field name; empty if the union has none.
    pub(crate) discriminator: Str,
    /// Alternating member field name and discriminator value, in `lists`.
    pub(crate) members: Span,
}

/// A kind that resolves to a schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KindEntry {
    pub(crate) group: Str,
    pub(crate) version: Str,
    pub(crate) kind: Str,
    pub(crate) node: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Group {
    pub(crate) name: Str,
    /// In `versions`, in discovery order.
    pub(crate) versions: Span,
    /// Index into `versions`.
    pub(crate) preferred: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GroupVersion {
    pub(crate) group: Str,
    pub(crate) version: Str,
    /// In `resources`, sorted by name; a subresource `pods/status` follows
    /// its resource.
    pub(crate) resources: Span,
}

/// Verbs in the order discovery lists them; bit `i` of [`Resource::verbs`]
/// is `VERBS[i]`.
pub(crate) const VERBS: [&str; 8] = [
    "create",
    "delete",
    "deletecollection",
    "get",
    "list",
    "patch",
    "update",
    "watch",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Resource {
    /// Plural name, or `plural/subresource`.
    pub(crate) name: Str,
    pub(crate) singular: Str,
    pub(crate) kind_group: Str,
    pub(crate) kind_version: Str,
    pub(crate) kind: Str,
    pub(crate) namespaced: bool,
    pub(crate) verbs: u8,
    pub(crate) short_names: Span,
    pub(crate) categories: Span,
    pub(crate) storage_version_hash: Str,
    /// Schema of the kind, or `NONE` if the kind is not an object in a body.
    pub(crate) node: u32,
}

/// A set of schemas, and for the built-in set the kinds and resources that
/// use them.
#[derive(Clone, Debug)]
pub struct Tables {
    pub(crate) strs: Cow<'static, str>,
    pub(crate) nodes: Cow<'static, [Node]>,
    pub(crate) fields: Cow<'static, [Field]>,
    pub(crate) extras: Cow<'static, [Extra]>,
    pub(crate) lists: Cow<'static, [Str]>,
    pub(crate) subs: Cow<'static, [u32]>,
    pub(crate) unions: Cow<'static, [Union]>,
    /// Sorted by group, version, kind.
    pub(crate) kinds: Cow<'static, [KindEntry]>,
    pub(crate) groups: Cow<'static, [Group]>,
    pub(crate) versions: Cow<'static, [GroupVersion]>,
    pub(crate) resources: Cow<'static, [Resource]>,
    pub(crate) proto_order: OnceLock<Vec<u16>>,
}

impl Tables {
    pub(crate) fn str(&self, s: Str) -> &str {
        &self.strs[s.range()]
    }

    /// Parallel to `fields`: for the field span of a struct, the offsets of
    /// its fields in the order of their protobuf paths, those without one
    /// last. Computed on first use.
    pub(crate) fn proto_order(&self) -> &[u16] {
        self.proto_order.get_or_init(|| {
            let mut order = vec![0; self.fields.len()];
            for node in self.nodes.iter() {
                let span = node.fields.range();
                let fields = &self.fields[span.clone()];
                // Only built-in structs have protobuf paths, and none is this large.
                let Ok(len) = u16::try_from(fields.len()) else {
                    continue;
                };
                let mut offsets: Vec<u16> = (0..len).collect();
                offsets.sort_by_key(|at| {
                    let path = fields[usize::from(*at)].proto_path;
                    (path[0] == 0, path)
                });
                order[span].copy_from_slice(&offsets);
            }
            order
        })
    }
}
