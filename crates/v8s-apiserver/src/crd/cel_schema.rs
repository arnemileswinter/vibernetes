//! What expressions see of a schema and of its values: property names in a form that is
//! an identifier, the type and name of every resource, and nothing a schema leaves open.

use std::borrow::Cow;
use std::sync::Arc;

use serde_json::{Map, Value, json};
use v8s_api::schema::{Kind, ListType, Schema};
use v8s_cel::{Key, List, ListKind, MapValue, RESERVED};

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
            let kind = match schema.list_type() {
                ListType::Atomic => ListKind::Atomic,
                ListType::Set => ListKind::Set,
                ListType::Map => {
                    let keys = schema.list_map_keys().map(|key| match escape(key) {
                        Some(escaped) => escaped.into_owned(),
                        None => format!("{HIDDEN}{key}"),
                    });
                    ListKind::Map(keys.collect())
                }
            };
            v8s_cel::Value::List(Arc::new(List::new(items.collect(), kind)))
        }
        _ => v8s_cel::Value::from_json_typed(document, schema),
    }
}

#[cfg(test)]
mod tests {
    use v8s_api::schema::OwnedSchema;
    use v8s_cel::{Activation, Budget, Env, RUNTIME_BUDGET, Type};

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

    /// The table of upstream's `TestListAdd` (v1.38). Its case of a map list with an escaped
    /// key holds here for unstructured values as well.
    #[test]
    fn lists_are_added_and_compared_by_their_declared_type() {
        let object = |strings: &[&str]| {
            let mut properties = json!({"value": {"type": "integer"}});
            for name in strings {
                properties[*name] = json!({"type": "string"});
            }
            json!({"type": "object", "properties": properties})
        };
        let list = |items: &Value| json!({"type": "array", "items": items});
        let set = |items: &Value| json!({"type": "array", "items": items, "x-kubernetes-list-type": "set"});
        let map = |keys: &[&str], items: &Value| {
            json!({"type": "array", "items": items, "x-kubernetes-list-type": "map",
                "x-kubernetes-list-map-keys": keys})
        };
        let (string, integer) = (json!({"type": "string"}), json!({"type": "integer"}));
        let wide = object(&["key1", "key2", "key3", "key4"]);
        let port = json!({"type": "object", "properties": {
            "name": string, "port": integer, "value": integer}});
        let nested = json!({"type": "object", "properties": {
            "name": string, "info": {"type": "object", "properties": {"s": string}}}});
        let schema = json!({"type": "object", "properties": {
            "tags": list(&string),
            "i32s": list(&integer),
            "items": list(&object(&["key1", "key2"])),
            "nested": list(&nested),
            "empty": list(&integer),
            "mapList": map(&["key1", "key2"], &object(&["key1", "key2"])),
            "ifList": map(&["if"], &object(&["if"])),
            "wide": map(&["key1", "key2", "key3", "key4"], &wide),
            "tri": map(&["key1", "key2", "key3"], &wide),
            "ptrList": map(&["name", "port"], &port),
            "setList": set(&integer),
            "ptrSet": set(&integer),
            "setOfLists": set(&list(&string)),
        }});
        let schema = visible(&schema, Place::Elsewhere).unwrap();
        let schema = OwnedSchema::from_openapi(&schema).unwrap();

        let pair =
            |one: &str, two: &str, value: i64| json!({"key1": one, "key2": two, "value": value});
        let word = |word: &str, value: i64| json!({"if": word, "value": value});
        let four = |keys: [&str; 4], value: i64| {
            json!({"key1": keys[0], "key2": keys[1], "key3": keys[2], "key4": keys[3],
                "value": value})
        };
        let port =
            |name: &str, port: i64, value: i64| json!({"name": name, "port": port, "value": value});
        let documents = [
            (
                "x",
                json!({
                    "tags": ["a", "b", "c"],
                    "i32s": [1, 2, 3],
                    "items": [pair("k1v1", "k2v1", 1), pair("k1v2", "k2v2", 2)],
                    "nested": [{"name": "n1", "info": {"s": "hello"}}],
                    "empty": [],
                    "mapList": [pair("k1v1", "k2v1", 1), pair("k1v2", "k2v2", 2)],
                    "ifList": [word("a", 1), word("b", 2)],
                    "wide": [four(["a b", "c", "d", "e"], 1)],
                    "tri": [four(["ta", "tb", "tc", ""], 1), four(["td", "te", "tf", ""], 2)],
                    "ptrList": [port("a", 80, 1), port("b", 81, 2)],
                    "setList": [1, 2, 3],
                    "ptrSet": [80, 81],
                    "setOfLists": [["a b", "c"], ["x"]],
                }),
            ),
            (
                "y",
                json!({
                    "tags": ["d", "e"],
                    "i32s": [30],
                    "items": [pair("yk1", "yk2", 7)],
                    "nested": [],
                    "empty": [],
                    "mapList": [pair("k1v1", "k2v1", 10), pair("k1v3", "k2v3", 3)],
                    "ifList": [word("a", 10), word("c", 3)],
                    "wide": [four(["a", "b c", "d", "e"], 2)],
                    "tri": [four(["tg", "th", "ti", ""], 3)],
                    "ptrList": [port("b", 81, 20), port("c", 82, 3)],
                    "setList": [3, 30],
                    "ptrSet": [81, 82],
                    "setOfLists": [["a", "b c"], ["x"]],
                }),
            ),
            (
                "z",
                json!({
                    "mapList": [
                        pair("k1v3", "k2v3", 3), pair("k1v1", "k2v1", 10), pair("k1v2", "k2v2", 2)
                    ],
                    "ifList": [word("b", 2), word("a", 1)],
                    "wide": [four(["a", "b c", "d", "e"], 2), four(["a b", "c", "d", "e"], 1)],
                    "tri": [four(["td", "te", "tf", ""], 2), four(["ta", "tb", "tc", ""], 1)],
                    "ptrList": [port("c", 82, 3), port("a", 80, 1), port("b", 81, 20)],
                    "setList": [30, 3, 2, 1],
                    "ptrSet": [82, 80, 81],
                    "setOfLists": [["x"], ["a b", "c"]],
                }),
            ),
            (
                "w",
                json!({
                    "mapList": [pair("k1v1", "k2v1", 1), pair("k1v1", "k2v1", 1)],
                    "setList": [1, 1, 1],
                }),
            ),
        ];
        let eval = |source: &str| {
            let mut env = Env::new();
            let mut activation = Activation::new();
            for (name, document) in &documents {
                env = env.variable(name, Type::Dyn);
                activation = activation.bind(name, value(document, schema.root()));
            }
            env.compile(source)
                .unwrap()
                .eval(&activation, &mut Budget::new(RUNTIME_BUDGET))
        };
        for source in [
            "(x.tags + ['d']) == ['a', 'b', 'c', 'd']",
            "(x.tags + y.tags) == ['a', 'b', 'c', 'd', 'e']",
            "(x.i32s + [4]) == [1, 2, 3, 4]",
            "(x.i32s + y.i32s) == [1, 2, 3, 30]",
            "(x.empty + [1]) == [1]",
            "(x.tags + []) == ['a', 'b', 'c']",
            "(x.tags + ['d'] + y.tags) == ['a', 'b', 'c', 'd', 'd', 'e']",
            "(x.items + [{'key1': 'lk1', 'key2': 'lk2', 'value': 100}])[2].value == 100",
            "(x.items + [{'key1': 'lk1', 'key2': 'lk2', 'value': 100}]).exists(e, e.key1 == 'lk1')",
            "([{'key1': 'lk1'}] + x.items)[0].key1 == 'lk1' && ([{'key1': 'lk1'}] + x.items)[1].key1 == 'k1v1'",
            "(x.items + y.items)[2].key1 == 'yk1'",
            "(x.nested + [{'name': 'n2', 'info': {'s': 'deep'}}])[1].info.s == 'deep'",
            "size(x.items + [{'key1': 'lk1'}]) == 3",
            "(x.i32s + [4]).all(i, i < 100)",
            "4 in (x.i32s + [4])",
            "(x.tags + [1])[3] == 1",
            "(x.mapList + y.mapList)[0].value == 10 && size(x.mapList + y.mapList) == 3",
            "(x.mapList + y.mapList)[2].key1 == 'k1v3'",
            "(x.mapList + [{'key1': 'k1v1', 'key2': 'k2v1', 'value': 99}])[0].value == 99 && size(x.mapList + [{'key1': 'k1v1', 'key2': 'k2v1', 'value': 99}]) == 2",
            "(x.mapList + [{'key1': 'k1v9', 'key2': 'k2v9', 'value': 9}])[2].value == 9",
            "(x.mapList + y.mapList + [{'key1': 'k1v3', 'key2': 'k2v3', 'value': 33}])[2].value == 33",
            "(x.mapList + y.mapList) == z.mapList",
            "(x.ifList + y.ifList)[0].value == 10 && size(x.ifList + y.ifList) == 3",
            "(x.ifList + y.ifList)[2].__if__ == 'c'",
            "x.ifList == z.ifList",
            "size(x.wide + y.wide) == 2 && (x.wide + y.wide)[0].value == 1",
            "(x.wide + y.wide) == z.wide && z.wide == (x.wide + y.wide)",
            "size(x.tri + y.tri) == 3 && x.tri == z.tri",
            "(x.ptrList + y.ptrList)[1].value == 20 && size(x.ptrList + y.ptrList) == 3",
            "(x.ptrList + y.ptrList) == z.ptrList && z.ptrList == (x.ptrList + y.ptrList)",
            "x.mapList != y.mapList",
            "(x.mapList + y.mapList) != x.mapList && x.mapList != (x.mapList + y.mapList)",
            "(x.mapList + [{'key1': 'A', 'key2': 'B', 'value': 9}]) != (x.mapList + [{'key1': 'C', 'key2': 'D', 'value': 9}])",
            "(x.mapList + [{'key1': 'A', 'key2': 'B', 'value': 1}]) != (x.mapList + [{'key1': 'A', 'key2': 'B', 'value': 2}])",
            "x.mapList != w.mapList && w.mapList != x.mapList",
            "(x.mapList + w.mapList) != w.mapList",
            "(x.setList + [3, 4]) == [1, 2, 3, 4]",
            "(x.setList + y.setList) == [1, 2, 3, 30]",
            "(x.setList + [4]) == [4, 3, 2, 1]",
            "(x.setList + [4] + [4, 5]) == [1, 2, 3, 4, 5]",
            "(x.setList + y.setList) == z.setList && z.setList == (x.setList + y.setList)",
            "x.setList != y.setList",
            "(x.setList + y.setList) != x.setList && x.setList != (x.setList + y.setList)",
            "(x.setList + [4]) == (x.setList + [4])",
            "[x.setList].all(s, (s + y.setList) == (s + y.setList))",
            "(x.setList + [4]) != (x.setList + [5])",
            "size(x.ptrSet + y.ptrSet) == 3 && (x.ptrSet + y.ptrSet)[2] == 82",
            "(x.ptrSet + y.ptrSet) == z.ptrSet && z.ptrSet == (x.ptrSet + y.ptrSet)",
            "x.setList != w.setList && w.setList != x.setList",
            "x.setList != [1, 1, 3]",
            "(x.setList + [4]) != [1, 1, 3, 4]",
        ] {
            assert_eq!(eval(source).unwrap().as_bool(), Some(true), "{source}");
        }
        for (source, problem) in [
            ("(x.tags + dyn(1)) == ['a']", "no such overload"),
            ("(x.i32s + [4])[10] == 1", "index out of bounds: 10"),
            ("(x.mapList + dyn(1)) == x.mapList", "no such overload"),
            (
                "(x.mapList + y.mapList + dyn(1)) == x.mapList",
                "no such overload",
            ),
            (
                "x.setOfLists == z.setOfLists",
                "listSet operations are only supported on lists of scalar values",
            ),
            (
                "x.setOfLists == [['a b', 'c'], ['x']]",
                "listSet operations are only supported on lists of scalar values",
            ),
            (
                "size(x.setOfLists + y.setOfLists) == 3",
                "listSet operations are only supported on lists of scalar values",
            ),
            (
                "size(x.setOfLists + [['x']]) == 2",
                "listSet operations are only supported on lists of scalar values",
            ),
            ("(x.setList + dyn(1)) == x.setList", "no such overload"),
            (
                "(x.setList + y.setList + dyn(1)) == x.setList",
                "no such overload",
            ),
        ] {
            let error = eval(source).unwrap_err().to_string();
            assert!(error.contains(problem), "{source}: {error}");
        }
    }
}
