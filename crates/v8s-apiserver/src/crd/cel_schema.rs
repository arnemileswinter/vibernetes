//! What expressions see of a schema and of its values: property names in a form that is
//! an identifier, the type and name of every resource, and nothing a schema leaves open.

use std::borrow::Cow;
use std::sync::Arc;

use serde_json::{Map, Value, json};
use v8s_api::schema::{Kind, Schema};
use v8s_cel::{Key, MapValue};

/// Words the grammar of expressions reserves.
const RESERVED: [&str; 21] = [
    "as",
    "break",
    "const",
    "continue",
    "else",
    "false",
    "for",
    "function",
    "if",
    "import",
    "in",
    "let",
    "loop",
    "namespace",
    "null",
    "package",
    "return",
    "true",
    "var",
    "void",
    "while",
];

/// What the name of an object may be long, and one that something is still appended to.
const NAME_LENGTH: i64 = 253;
const GENERATE_NAME_LENGTH: i64 = NAME_LENGTH - 1;

/// Begins the key of what a value holds but no expression can select. It takes part in
/// comparisons only.
const HIDDEN: char = '?';

/// The identifier an expression selects the property by; `None` for a name that has none.
pub fn escape(name: &str) -> Option<Cow<'_, str>> {
    if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    if RESERVED.contains(&name) {
        return Some(format!("__{name}__").into());
    }
    let plain = |c: char| c.is_ascii_alphanumeric() || c == '_';
    if name.chars().all(plain) && !name.contains("__") {
        return Some(name.into());
    }
    let mut escaped = String::with_capacity(name.len() + 16);
    let mut rest = name;
    while let Some(c) = rest.chars().next() {
        let (written, length) = match c {
            '_' if rest.starts_with("__") => ("__underscores__", 2),
            '.' => ("__dot__", 1),
            '-' => ("__dash__", 1),
            '/' => ("__slash__", 1),
            _ if plain(c) => (&rest[..1], 1),
            _ => return None,
        };
        escaped.push_str(written);
        rest = &rest[length..];
    }
    Some(escaped.into())
}

/// Where a schema stands: what resources always have is visible whether or not their
/// schema declares it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// The root of a custom resource.
    Resource,
    /// `apiVersion` or `kind` of a resource.
    ObjectType,
    /// `metadata` of a resource.
    Metadata,
    /// `name` or `generateName`, and how long it can be.
    Name(i64),
    Elsewhere,
}

impl Place {
    /// The place of a schema that `declared` is the text of.
    fn of(self, declared: &Value) -> Self {
        if declared.get("x-kubernetes-embedded-resource") == Some(&Value::Bool(true)) {
            Self::Resource
        } else {
            self
        }
    }

    /// The place of the property `name` of the schema `declared`, which is at this place.
    pub fn property(self, declared: &Value, name: &str) -> Self {
        match (self.of(declared), name) {
            (Self::Resource, _) if declares_resource(declared) => Self::Elsewhere,
            (Self::Resource, "apiVersion" | "kind") => Self::ObjectType,
            (Self::Resource, "metadata") => Self::Metadata,
            (Self::Metadata, "name") => Self::Name(NAME_LENGTH),
            (Self::Metadata, "generateName") => Self::Name(GENERATE_NAME_LENGTH),
            _ => Self::Elsewhere,
        }
    }

    /// Properties the schema has at this place without declaring them.
    fn implied(self, declared: &Value) -> &'static [&'static str] {
        match self.of(declared) {
            Self::Resource if !declares_resource(declared) => &["apiVersion", "kind", "metadata"],
            Self::Metadata => &["name", "generateName"],
            _ => &[],
        }
    }
}

/// Whether the schema itself declares all that is visible of every resource.
fn declares_resource(schema: &Value) -> bool {
    [
        ("/properties/kind", "string"),
        ("/properties/apiVersion", "string"),
        ("/properties/metadata", "object"),
        ("/properties/metadata/properties/name", "string"),
        ("/properties/metadata/properties/generateName", "string"),
    ]
    .iter()
    .all(|(pointer, kind)| {
        schema
            .pointer(pointer)
            .and_then(|declared| declared.get("type"))
            .is_some_and(|declared| declared == kind)
    })
}

/// The schema that expressions on `schema` are checked against; `None` if it does not
/// say enough for any.
pub fn visible(schema: &Value, place: Place) -> Option<Value> {
    let copied = |keys: &[&str]| -> Map<String, Value> {
        keys.iter()
            .filter_map(|key| Some(((*key).to_owned(), schema.get(*key)?.clone())))
            .collect()
    };
    match place.of(schema) {
        Place::ObjectType => return Some(json!({"type": "string"})),
        Place::Name(longest) => {
            let declared = schema.get("maxLength").and_then(Value::as_i64);
            let longest = declared.map_or(longest, |declared| declared.min(longest));
            return Some(json!({"type": "string", "maxLength": longest}));
        }
        Place::Metadata => return Some(object(schema, place, &[])),
        Place::Resource | Place::Elsewhere => {}
    }
    if schema.get("x-kubernetes-int-or-string") == Some(&Value::Bool(true)) {
        return Some(copied(&["x-kubernetes-int-or-string", "maxLength"]).into());
    }
    match schema.get("type")?.as_str()? {
        "array" => {
            let mut array = copied(&[
                "type",
                "maxItems",
                "x-kubernetes-list-type",
                "x-kubernetes-list-map-keys",
            ]);
            let items = visible(schema.get("items")?, Place::Elsewhere)?;
            array.insert("items".to_owned(), items);
            Some(array.into())
        }
        "object" => match schema.get("additionalProperties") {
            Some(values) if values.is_object() => {
                let mut map = copied(&["type", "maxProperties"]);
                let values = visible(values, Place::Elsewhere)?;
                map.insert("additionalProperties".to_owned(), values);
                Some(map.into())
            }
            _ => {
                let declared: Vec<&String> = schema
                    .get("properties")
                    .and_then(Value::as_object)
                    .into_iter()
                    .flat_map(Map::keys)
                    .collect();
                Some(object(schema, place, &declared))
            }
        },
        "string" => Some(copied(&["type", "format", "maxLength", "enum"]).into()),
        "boolean" | "integer" | "number" => Some(copied(&["type", "format"]).into()),
        _ => None,
    }
}

/// An object with the properties `declared` and those that its place implies.
fn object(schema: &Value, place: Place, declared: &[&String]) -> Value {
    let required = |name: &str| {
        schema
            .get("required")
            .and_then(Value::as_array)
            .is_some_and(|required| required.iter().any(|required| required == name))
    };
    let mut properties = Map::new();
    let mut needed = Vec::new();
    let implied = place.implied(schema);
    let declared = declared.iter().map(|name| name.as_str());
    for name in implied.iter().copied().chain(declared) {
        let Some(escaped) = escape(name) else {
            continue;
        };
        if properties.contains_key(escaped.as_ref()) {
            continue;
        }
        let property = schema
            .get("properties")
            .and_then(|properties| properties.get(name))
            .unwrap_or(&Value::Null);
        let Some(mut seen) = visible(property, place.property(schema, name)) else {
            continue;
        };
        if required(name) {
            needed.push(Value::from(escaped.as_ref()));
        }
        if let Some(default) = property.get("default") {
            seen["default"] = default.clone();
        }
        properties.insert(escaped.into_owned(), seen);
    }
    json!({"type": "object", "properties": properties, "required": needed})
}

/// The value of a document that `schema`, made by [`visible`], describes.
pub fn value(document: &Value, schema: Schema<'_>) -> v8s_cel::Value {
    match (document, schema.kind()) {
        (Value::Object(object), Kind::Struct) => {
            let entries = object.iter().map(|(name, held)| {
                let seen = escape(name).filter(|_| !held.is_null()).and_then(|name| {
                    let property = schema.child(&name)?;
                    Some((Key::String(name.into()), value(held, property)))
                });
                seen.unwrap_or_else(|| {
                    let hidden = format!("{HIDDEN}{name}");
                    let held = v8s_cel::Value::from_json(held);
                    (Key::String(hidden.into()), held)
                })
            });
            v8s_cel::Value::Map(Arc::new(entries.collect::<MapValue>()))
        }
        (Value::Object(object), Kind::Map) => {
            let entries = object.iter().map(|(name, held)| {
                let held = match schema.additional() {
                    Some(schema) => value(held, schema),
                    None => v8s_cel::Value::from_json(held),
                };
                (Key::String(name.as_str().into()), held)
            });
            v8s_cel::Value::Map(Arc::new(entries.collect::<MapValue>()))
        }
        (Value::Array(items), Kind::List) => {
            let items = items.iter().map(|held| match schema.items() {
                Some(schema) => value(held, schema),
                None => v8s_cel::Value::from_json(held),
            });
            v8s_cel::Value::List(Arc::new(items.collect()))
        }
        _ => v8s_cel::Value::from_json_typed(document, schema),
    }
}

#[cfg(test)]
mod tests {
    use v8s_api::schema::OwnedSchema;

    use super::*;

    /// The table of upstream's `TestEscaping` (v1.38).
    #[test]
    fn names_are_escaped_as_upstream() {
        for (name, escaped) in [
            ("a.a", "a__dot__a"),
            ("a-a", "a__dash__a"),
            ("a__a", "a__underscores__a"),
            ("a.-/__a", "a__dot____dash____slash____underscores__a"),
            ("a._a", "a__dot___a"),
            ("a__.__a", "a__underscores____dot____underscores__a"),
            ("a___a", "a__underscores___a"),
            ("a____a", "a__underscores____underscores__a"),
            ("a__dot__a", "a__underscores__dot__underscores__a"),
            (
                "a__underscores__a",
                "a__underscores__underscores__underscores__a",
            ),
        ] {
            assert_eq!(escape(name).as_deref(), Some(escaped));
        }
        for name in RESERVED {
            assert_eq!(escape(name).unwrap(), format!("__{name}__"));
        }
        for name in [
            "has",
            "all",
            "exists",
            "size",
            "matches",
            "duration",
            "getDate",
            "_if",
            "_has",
            "_anything",
        ] {
            assert_eq!(escape(name).as_deref(), Some(name));
        }
        for name in ["", "@", "1up", "👑", "a-👑"] {
            assert_eq!(escape(name), None);
        }
    }

    /// The table of upstream's `TestWithTypeAndObjectMetaNameLength` (v1.38).
    #[test]
    fn the_name_of_a_resource_has_a_bound() {
        let lengths = |metadata: Value| {
            let schema = json!({"type": "object", "properties": {"metadata": metadata}});
            let seen = visible(&schema, Place::Resource).unwrap();
            let length = |name: &str| {
                seen["properties"]["metadata"]["properties"][name]["maxLength"].clone()
            };
            (length("name"), length("generateName"))
        };
        let name = |name: Value| json!({"type": "object", "properties": {"name": name}});
        assert_eq!(lengths(json!({"type": "object"})), (json!(253), json!(252)));
        for (declared, bound) in [(63, 63), (1000, 253)] {
            let metadata = name(json!({"type": "string", "maxLength": declared}));
            assert_eq!(lengths(metadata), (json!(bound), json!(252)));
        }
    }

    #[test]
    fn a_schema_that_leaves_a_value_open_hides_it() {
        let schema = json!({"type": "object", "properties": {
            "open": {"x-kubernetes-preserve-unknown-fields": true},
            "list": {"type": "array", "items": {"x-kubernetes-preserve-unknown-fields": true}},
            "map": {"type": "object", "additionalProperties": {
                "x-kubernetes-preserve-unknown-fields": true}},
            "a-b": {"type": "string"},
            "1up": {"type": "string"},
            "either": {"x-kubernetes-int-or-string": true},
            "pod": {"type": "object", "x-kubernetes-embedded-resource": true,
                "x-kubernetes-preserve-unknown-fields": true},
        }, "required": ["a-b", "1up"]});
        let seen = visible(&schema, Place::Elsewhere).unwrap();
        let names: Vec<&String> = seen["properties"].as_object().unwrap().keys().collect();
        assert_eq!(names, ["a__dash__b", "either", "pod"]);
        assert_eq!(seen["required"], json!(["a__dash__b"]));
        let pod = seen["properties"]["pod"]["properties"].as_object().unwrap();
        let names: Vec<&String> = pod.keys().collect();
        assert_eq!(names, ["apiVersion", "kind", "metadata"]);
    }

    #[test]
    fn an_unknown_field_is_not_mistaken_for_a_property() {
        let schema = json!({"type": "object", "x-kubernetes-preserve-unknown-fields": true,
            "properties": {"a-b": {"type": "string"}}});
        let schema = OwnedSchema::from_openapi(&visible(&schema, Place::Elsewhere).unwrap());
        let schema = schema.unwrap();
        let seen = |document: Value| match value(&document, schema.root()) {
            v8s_cel::Value::Map(map) => map.field("a__dash__b").cloned(),
            _ => None,
        };
        let real = seen(json!({"a-b": "real", "a__dash__b": "fake"}));
        assert_eq!(real, Some(v8s_cel::Value::string("real")));
        assert_eq!(seen(json!({"a__dash__b": "fake"})), None);
        assert_eq!(seen(json!({"a-b": null})), None);
    }
}
