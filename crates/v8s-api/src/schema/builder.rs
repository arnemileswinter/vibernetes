//! Builds schema tables from OpenAPI v3 schemas.
//!
//! The build script compiles this file to produce the built-in tables from
//! the upstream documents; at run time the same code turns the structural
//! schema of a CustomResourceDefinition into a table.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::OnceLock;

use serde_json::{Map, Value};

use super::table::{
    Extra, Field, Kind, ListType, NONE, Node, ProtoType, Span, Str, Tables, Union, field_flags,
    node_flags,
};

/// A schema that cannot be turned into a table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaError {
    /// JSON path of the offending schema node.
    pub path: String,
    /// What is wrong with it.
    pub message: String,
}

impl std::fmt::Display for SchemaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

impl std::error::Error for SchemaError {}

type Result<T> = std::result::Result<T, SchemaError>;

/// Names the kind of definitions whose JSON form their schema does not
/// describe.
pub(crate) type SpecialKinds = fn(&str) -> Option<Kind>;

const REF_PREFIX: &str = "#/components/schemas/";

pub(crate) struct Builder<'d> {
    pub(crate) strs: String,
    pub(crate) nodes: Vec<Node>,
    pub(crate) fields: Vec<Field>,
    pub(crate) extras: Vec<Extra>,
    pub(crate) lists: Vec<Str>,
    pub(crate) subs: Vec<u32>,
    pub(crate) unions: Vec<Union>,
    interned: HashMap<String, Str>,
    anonymous: HashMap<Node, u32>,
    /// Definitions `$ref` resolves in, and the kind of those that are not
    /// what their schema says.
    defs: Option<(&'d Map<String, Value>, SpecialKinds)>,
    pub(crate) named: HashMap<String, u32>,
    path: Vec<String>,
}

impl<'d> Builder<'d> {
    /// A builder for self-contained schemas: `$ref` is an error.
    pub(crate) fn new() -> Self {
        Self {
            strs: String::new(),
            nodes: Vec::new(),
            fields: Vec::new(),
            extras: Vec::new(),
            lists: Vec::new(),
            subs: Vec::new(),
            unions: Vec::new(),
            interned: HashMap::new(),
            anonymous: HashMap::new(),
            defs: None,
            named: HashMap::new(),
            path: Vec::new(),
        }
    }

    /// A builder that resolves `$ref` in `defs`. `special` names the kind of
    /// definitions whose JSON form their schema does not describe.
    #[allow(dead_code, reason = "only the build script has definitions to resolve")]
    pub(crate) fn with_definitions(
        defs: &'d Map<String, Value>,
        special: fn(&str) -> Option<Kind>,
    ) -> Self {
        Self {
            defs: Some((defs, special)),
            ..Self::new()
        }
    }

    pub(crate) fn finish(self) -> Tables {
        Tables {
            strs: Cow::Owned(self.strs),
            nodes: Cow::Owned(self.nodes),
            fields: Cow::Owned(self.fields),
            extras: Cow::Owned(self.extras),
            lists: Cow::Owned(self.lists),
            subs: Cow::Owned(self.subs),
            unions: Cow::Owned(self.unions),
            kinds: Cow::Borrowed(&[]),
            groups: Cow::Borrowed(&[]),
            versions: Cow::Borrowed(&[]),
            resources: Cow::Borrowed(&[]),
            proto_order: OnceLock::new(),
        }
    }

    pub(crate) fn intern(&mut self, s: &str) -> Str {
        if s.is_empty() {
            return Str::default();
        }
        if let Some(found) = self.interned.get(s) {
            return *found;
        }
        let interned = Str {
            off: len32(self.strs.len()),
            len: len32(s.len()),
        };
        self.strs.push_str(s);
        self.interned.insert(s.to_owned(), interned);
        interned
    }

    pub(crate) fn list<'s>(&mut self, items: impl IntoIterator<Item = &'s str>) -> Span {
        let start = self.lists.len();
        for item in items {
            let s = self.intern(item);
            self.lists.push(s);
        }
        match self.lists.len() - start {
            0 => Span::default(),
            len => Span {
                start: len32(start),
                len: len32(len),
            },
        }
    }

    /// The node of the named definition, built on first use.
    pub(crate) fn definition(&mut self, name: &str) -> Result<u32> {
        if let Some(id) = self.named.get(name) {
            return Ok(*id);
        }
        let Some((defs, special)) = self.defs else {
            return Err(self.error("'$ref' is not supported"));
        };
        let Some(schema) = defs.get(name) else {
            return Err(self.error(format!("unresolved reference to {name}")));
        };
        // Reserved before its content is built, so recursive types resolve.
        let id = len32(self.nodes.len());
        self.named.insert(name.to_owned(), id);
        self.nodes.push(empty_node(Kind::Untyped));
        let outer = std::mem::replace(&mut self.path, vec![name.to_owned()]);
        let mut node = match special(name) {
            Some(Kind::SchemaOrBool | Kind::SchemaOrArray | Kind::SchemaOrStringArray) => {
                let Some(kind) = special(name) else {
                    unreachable!()
                };
                let props = name.rsplit_once('.').map_or(name, |(package, _)| package);
                let elem = self.definition(&format!("{props}.JSONSchemaProps"))?;
                Node {
                    elem,
                    ..empty_node(kind)
                }
            }
            Some(kind) => empty_node(kind),
            None => self.node(self.object(schema)?)?,
        };
        self.path = outer;
        node.name = self.intern(name);
        self.nodes[id as usize] = node;
        Ok(id)
    }

    /// The node for `schema`, shared with every structurally equal anonymous
    /// node.
    pub(crate) fn schema(&mut self, schema: &Value) -> Result<u32> {
        let schema = self.object(schema)?;
        if let Some(reference) = schema.get("$ref") {
            let id = self.reference(reference)?;
            return self.map_type_override(id, schema);
        }
        if self.defs.is_some()
            && !schema.contains_key("type")
            && let Some([Value::Object(only)]) = schema
                .get("allOf")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
            && let Some(reference) = only.get("$ref")
        {
            let id = self.reference(reference)?;
            return self.map_type_override(id, schema);
        }
        let node = self.node(schema)?;
        if let Some(id) = self.anonymous.get(&node) {
            return Ok(*id);
        }
        let id = len32(self.nodes.len());
        self.anonymous.insert(node.clone(), id);
        self.nodes.push(node);
        Ok(id)
    }

    fn reference(&mut self, reference: &Value) -> Result<u32> {
        match reference.as_str().and_then(|r| r.strip_prefix(REF_PREFIX)) {
            Some(name) => self.definition(name),
            None => Err(self.error("'$ref' is not supported")),
        }
    }

    /// A reference with its own `x-kubernetes-map-type` is the definition
    /// with that map type.
    fn map_type_override(&mut self, id: u32, referrer: &Map<String, Value>) -> Result<u32> {
        let atomic = match self.string(referrer, "x-kubernetes-map-type")? {
            None => return Ok(id),
            Some("atomic") => true,
            Some("granular") => false,
            Some(other) => return Err(self.error(format!("unsupported map type {other:?}"))),
        };
        let mut node = self.nodes[id as usize].clone();
        if !matches!(node.kind, Kind::Struct | Kind::Map) {
            return Err(self.error("'x-kubernetes-map-type' on a reference to a non-map"));
        }
        if (node.flags & node_flags::ATOMIC != 0) == atomic {
            return Ok(id);
        }
        node.flags ^= node_flags::ATOMIC;
        if let Some(id) = self.anonymous.get(&node) {
            return Ok(*id);
        }
        let id = len32(self.nodes.len());
        self.anonymous.insert(node.clone(), id);
        self.nodes.push(node);
        Ok(id)
    }

    /// Schemas nest, and what this function has on the stack is there once for each level.
    /// So all that does not go into the schemas below is in functions of its own.
    fn node(&mut self, s: &Map<String, Value>) -> Result<Node> {
        let mut node = self.bare_node(s)?;
        let mut extra = Extra::EMPTY;
        if let Some(properties) = s.get("properties") {
            self.fields(s, properties, &mut node, &mut extra)?;
        } else {
            self.require(s, &mut extra)?;
        }
        if let Some(items) = s.get("items") {
            node.elem = self.child("items", items, &mut extra)?;
        }
        if let Some(additional) = s.get("additionalProperties") {
            let id = match additional {
                // Either way the keys are part of the schema and nothing
                // inside their values is.
                Value::Bool(_) => self.schema(&Value::Object(Map::new()))?,
                schema => self.child("additionalProperties", schema, &mut extra)?,
            };
            if node.kind == Kind::Untyped {
                extra.additional = id;
            } else {
                node.elem = id;
            }
        }
        self.value_validation(s, node.kind, &mut extra)?;
        // The built-in documents use `oneOf` only to describe types whose
        // kind is assigned by name.
        if self.defs.is_none() {
            extra.all_of = self.junctor(s, "allOf")?;
            extra.any_of = self.junctor(s, "anyOf")?;
            extra.one_of = self.junctor(s, "oneOf")?;
            if let Some(not) = s.get("not") {
                self.path.push("not".to_owned());
                extra.not = self.schema(not)?;
                self.path.pop();
            }
        }
        self.finish_node(s, node, extra)
    }

    fn finish_node(
        &mut self,
        s: &Map<String, Value>,
        mut node: Node,
        mut extra: Extra,
    ) -> Result<Node> {
        if let Some(unions) = s.get("x-kubernetes-unions") {
            extra.unions = self.unions(unions)?;
        }
        if extra != Extra::EMPTY {
            node.extra = len32(self.extras.len());
            self.extras.push(extra);
        }
        Ok(node)
    }

    /// What a schema says of itself, without the schemas below it.
    fn bare_node(&mut self, s: &Map<String, Value>) -> Result<Node> {
        let format = self.string(s, "format")?.unwrap_or_default();
        let ty = self.string(s, "type")?;
        let int_or_string = self.flag(s, "x-kubernetes-int-or-string")?;
        let kind = match ty {
            _ if int_or_string => Kind::IntOrString,
            None => Kind::Untyped,
            Some("boolean") => Kind::Bool,
            Some("integer") if format == "int32" => Kind::Int32,
            Some("integer") => Kind::Int64,
            Some("number") => Kind::Double,
            Some("string") if format == "byte" => Kind::Bytes,
            Some("string") => Kind::String,
            Some("array") => Kind::List,
            Some("object") => match (s.get("properties"), s.get("additionalProperties")) {
                (None, Some(_)) => Kind::Map,
                _ => Kind::Struct,
            },
            Some(other) => return Err(self.error(format!("unsupported type {other:?}"))),
        };
        let mut node = empty_node(kind);

        for (flag, key) in [
            (node_flags::NULLABLE, "nullable"),
            (
                node_flags::PRESERVE_UNKNOWN,
                "x-kubernetes-preserve-unknown-fields",
            ),
            (
                node_flags::EMBEDDED_RESOURCE,
                "x-kubernetes-embedded-resource",
            ),
        ] {
            if self.flag(s, key)? {
                node.flags |= flag;
            }
        }
        if self.string(s, "x-kubernetes-map-type")? == Some("atomic") {
            node.flags |= node_flags::ATOMIC;
        }
        if let Some(list_type) = self.string(s, "x-kubernetes-list-type")? {
            node.flags |= node_flags::LIST_TYPE_DECLARED;
            node.list_type = match list_type {
                "atomic" => ListType::Atomic,
                "set" => ListType::Set,
                "map" => ListType::Map,
                other => return Err(self.error(format!("unsupported list type {other:?}"))),
            };
        }
        if let Some(keys) = s.get("x-kubernetes-list-map-keys") {
            let keys = self.strings(keys, "x-kubernetes-list-map-keys")?;
            node.keys = self.list(keys);
        }
        Ok(node)
    }

    fn required<'v>(&self, s: &'v Map<String, Value>) -> Result<Vec<&'v str>> {
        s.get("required")
            .map_or_else(|| Ok(Vec::new()), |names| self.strings(names, "required"))
    }

    fn require(&mut self, s: &Map<String, Value>, extra: &mut Extra) -> Result<()> {
        let required = self.required(s)?;
        extra.required = self.list(required);
        Ok(())
    }

    /// The required names that are not among the fields go to `extra`.
    fn fields(
        &mut self,
        s: &Map<String, Value>,
        properties: &Value,
        node: &mut Node,
        extra: &mut Extra,
    ) -> Result<()> {
        let mut required = self.required(s)?;
        let properties = self.object(properties)?;
        let mut fields = Vec::with_capacity(properties.len());
        for (name, property) in properties {
            self.path.push(name.clone());
            let id = self.schema(property)?;
            fields.push(self.field(name, id, property, &mut required)?);
            self.path.pop();
        }
        node.fields = self.add_fields(fields);
        extra.required = self.list(required);
        Ok(())
    }

    fn add_fields(&mut self, mut fields: Vec<Field>) -> Span {
        fields.sort_by(|a, b| self.strs[a.name.range()].cmp(&self.strs[b.name.range()]));
        let span = Span {
            start: len32(self.fields.len()),
            len: len32(fields.len()),
        };
        self.fields.append(&mut fields);
        span
    }

    fn child(&mut self, key: &str, schema: &Value, extra: &mut Extra) -> Result<u32> {
        self.path.push(key.to_owned());
        let id = self.schema(schema)?;
        self.elem_default(schema, extra);
        self.path.pop();
        Ok(id)
    }

    fn elem_default(&mut self, schema: &Value, extra: &mut Extra) {
        if let Some(default) = schema.get("default").filter(|d| !d.is_null()) {
            extra.elem_default = self.intern(&default.to_string());
        }
    }

    fn field(
        &mut self,
        name: &str,
        node: u32,
        property: &Value,
        required: &mut Vec<&str>,
    ) -> Result<Field> {
        let p = self.object(property)?;
        let mut flags = 0;
        if let Some(at) = required.iter().position(|r| *r == name) {
            required.swap_remove(at);
            flags |= field_flags::REQUIRED;
        }
        for strategy in self
            .string(p, "x-kubernetes-patch-strategy")?
            .unwrap_or_default()
            .split(',')
        {
            flags |= match strategy {
                "" => 0,
                "merge" => field_flags::PATCH_MERGE,
                "replace" => field_flags::PATCH_REPLACE,
                "retainKeys" => field_flags::PATCH_RETAIN_KEYS,
                other => return Err(self.error(format!("unsupported patch strategy {other:?}"))),
            };
        }
        let merge_key = self
            .string(p, "x-kubernetes-patch-merge-key")?
            .unwrap_or_default();
        let default = match p.get("default") {
            Some(default) if !default.is_null() => default.to_string(),
            _ => String::new(),
        };
        Ok(Field {
            name: self.intern(name),
            node,
            flags,
            proto: ProtoType::None,
            proto_path: [0; 3],
            merge_key: self.intern(merge_key),
            default: self.intern(&default),
        })
    }

    fn value_validation(
        &mut self,
        s: &Map<String, Value>,
        kind: Kind,
        extra: &mut Extra,
    ) -> Result<()> {
        let format = self.string(s, "format")?.unwrap_or_default();
        // The kind of a built-in type's node says these formats already.
        let said = self.defs.is_some()
            && matches!(
                (kind, format),
                (Kind::Int32, "int32") | (Kind::Int64, "int64") | (Kind::Bytes, "byte")
            );
        if !said {
            extra.format = self.intern(format);
        }
        extra.maximum = self.number(s, "maximum")?;
        extra.minimum = self.number(s, "minimum")?;
        extra.multiple_of = self.number(s, "multipleOf")?;
        extra.exclusive_maximum = self.flag(s, "exclusiveMaximum")?;
        extra.exclusive_minimum = self.flag(s, "exclusiveMinimum")?;
        extra.unique_items = self.flag(s, "uniqueItems")?;
        extra.max_length = self.count(s, "maxLength")?;
        extra.min_length = self.count(s, "minLength")?;
        extra.max_items = self.count(s, "maxItems")?;
        extra.min_items = self.count(s, "minItems")?;
        extra.max_properties = self.count(s, "maxProperties")?;
        extra.min_properties = self.count(s, "minProperties")?;
        let pattern = self.string(s, "pattern")?.unwrap_or_default();
        extra.pattern = self.intern(pattern);
        if let Some(values) = s.get("enum") {
            let Some(values) = values.as_array() else {
                return Err(self.error("'enum' must be an array"));
            };
            let texts: Vec<String> = values.iter().map(Value::to_string).collect();
            extra.enums = self.list(texts.iter().map(String::as_str));
        }
        if let Some(rules) = s.get("x-kubernetes-validations") {
            extra.validations = self.intern(&rules.to_string());
        }
        Ok(())
    }

    fn junctor(&mut self, s: &Map<String, Value>, key: &str) -> Result<Span> {
        let Some(clauses) = s.get(key) else {
            return Ok(Span::default());
        };
        let Some(clauses) = clauses.as_array() else {
            return Err(self.error(format!("'{key}' must be an array")));
        };
        let mut ids = Vec::with_capacity(clauses.len());
        for (i, clause) in clauses.iter().enumerate() {
            self.path.push(format!("{key}[{i}]"));
            ids.push(self.schema(clause)?);
            self.path.pop();
        }
        let start = len32(self.subs.len());
        self.subs.append(&mut ids);
        Ok(Span {
            start,
            len: len32(clauses.len()),
        })
    }

    fn unions(&mut self, unions: &Value) -> Result<Span> {
        let Some(unions) = unions.as_array() else {
            return Err(self.error("'x-kubernetes-unions' must be an array"));
        };
        let mut built = Vec::with_capacity(unions.len());
        for union in unions {
            let union = self.object(union)?;
            let discriminator = self.string(union, "discriminator")?.unwrap_or_default();
            let mut members = Vec::new();
            if let Some(fields) = union.get("fields-to-discriminateBy") {
                for (field, value) in self.object(fields)? {
                    members.push(field.as_str());
                    members.push(value.as_str().unwrap_or_default());
                }
            }
            built.push(Union {
                discriminator: self.intern(discriminator),
                members: self.list(members),
            });
        }
        let start = len32(self.unions.len());
        let len = len32(built.len());
        self.unions.append(&mut built);
        Ok(Span { start, len })
    }

    fn object<'v>(&self, value: &'v Value) -> Result<&'v Map<String, Value>> {
        value
            .as_object()
            .ok_or_else(|| self.error("must be an object"))
    }

    fn string<'v>(&self, s: &'v Map<String, Value>, key: &str) -> Result<Option<&'v str>> {
        match s.get(key) {
            None => Ok(None),
            Some(Value::String(value)) => Ok(Some(value)),
            Some(_) => Err(self.error(format!("'{key}' must be a string"))),
        }
    }

    fn strings<'v>(&self, value: &'v Value, key: &str) -> Result<Vec<&'v str>> {
        value
            .as_array()
            .and_then(|items| items.iter().map(Value::as_str).collect())
            .ok_or_else(|| self.error(format!("'{key}' must be an array of strings")))
    }

    fn flag(&self, s: &Map<String, Value>, key: &str) -> Result<bool> {
        match s.get(key) {
            None => Ok(false),
            Some(Value::Bool(value)) => Ok(*value),
            Some(_) => Err(self.error(format!("'{key}' must be a boolean"))),
        }
    }

    fn number(&self, s: &Map<String, Value>, key: &str) -> Result<Option<f64>> {
        match s.get(key) {
            None => Ok(None),
            Some(value) => match value.as_f64() {
                Some(number) => Ok(Some(number)),
                None => Err(self.error(format!("'{key}' must be a number"))),
            },
        }
    }

    fn count(&self, s: &Map<String, Value>, key: &str) -> Result<Option<i64>> {
        match s.get(key) {
            None => Ok(None),
            Some(value) => match value.as_i64() {
                Some(count) => Ok(Some(count)),
                None => Err(self.error(format!("'{key}' must be an integer"))),
            },
        }
    }

    fn error(&self, message: impl Into<String>) -> SchemaError {
        SchemaError {
            path: self.path.join("."),
            message: message.into(),
        }
    }
}

fn empty_node(kind: Kind) -> Node {
    Node {
        kind,
        flags: 0,
        list_type: ListType::Atomic,
        name: Str::default(),
        fields: Span::default(),
        elem: NONE,
        keys: Span::default(),
        extra: NONE,
    }
}

/// Table indices are 32 bits; schemas are megabytes at most.
fn len32(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(NONE)
}
