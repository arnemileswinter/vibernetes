//! Embeds the OpenAPI documents of the served group versions: each vendored v3 document
//! with its enumerations, minified and gzipped, and the v2 document derived from them.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};
use std::{env, fs};

use serde_json::{Map, Value, json};

#[path = "src/gzip.rs"]
mod gzip;

const VENDORED: &str = "../../vendor/kubernetes/v1.38.0/openapi-v3";
const ENUMS: &str = "../../vendor/kubernetes/v1.38.0/openapi-enums.json";
const V3_REFS: &str = "#/components/schemas/";
const V2_REFS: &str = "#/definitions/";
const METHODS: [&str; 7] = ["get", "put", "post", "delete", "options", "head", "patch"];

/// What the vendored documents describe of deprecated resources that are not served.
const NOT_SERVED: [&str; 5] = [
    "/api/v1/componentstatuses",
    "/api/v1/componentstatuses/{name}",
    "io.k8s.api.core.v1.ComponentCondition",
    "io.k8s.api.core.v1.ComponentStatus",
    "io.k8s.api.core.v1.ComponentStatusList",
];

type Error = Box<dyn std::error::Error>;

fn stable(version: &str) -> bool {
    version
        .strip_prefix('v')
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// `api/v1` or `apis/<group>/<version>` for the document of a served group version.
fn served_path(file: &str) -> Option<String> {
    let name = file.strip_suffix("_openapi.json")?;
    let parts: Vec<&str> = name.split("__").collect();
    match parts.as_slice() {
        ["api", version] if stable(version) => Some(format!("api/{version}")),
        ["apis", group, version] if stable(version) => Some(format!("apis/{group}/{version}")),
        _ => None,
    }
}

/// Adds to the schema of a property what [`ENUMS`] has on it.
fn enumerate(schema: &mut Value, additions: &Value) {
    let (Value::Object(schema), Value::Object(additions)) = (schema, additions) else {
        return;
    };
    for (key, addition) in additions {
        let present = schema.entry(key.clone()).or_insert(Value::Null);
        match (&mut *present, addition) {
            (Value::Object(_), _) => enumerate(present, addition),
            (Value::String(text), Value::String(more)) => text.push_str(more),
            _ => *present = addition.clone(),
        }
    }
}

fn hash(data: &[u8]) -> String {
    let mut hasher = DefaultHasher::new();
    data.hash(&mut hasher);
    format!("{:016X}", hasher.finish())
}

/// A v3 schema as OpenAPI v2 can express it.
fn schema_v2(schema: &Value) -> Value {
    match schema {
        Value::Array(items) => items.iter().map(schema_v2).collect(),
        Value::Object(fields) => {
            let mut out = Map::new();
            for (key, value) in fields {
                match key.as_str() {
                    "$ref" => {
                        let target = value.as_str().unwrap_or_default();
                        out.insert(key.clone(), target.replace(V3_REFS, V2_REFS).into());
                    }
                    // A reference wrapped to carry a description or default.
                    "allOf" => match value.as_array().map(Vec::as_slice) {
                        Some([only]) if only.get("$ref").is_some() => {
                            if let Value::Object(reference) = schema_v2(only) {
                                out.extend(reference);
                            }
                        }
                        _ => {
                            out.insert(key.clone(), schema_v2(value));
                        }
                    },
                    // Upstream leaves the defaults of built-in kinds out of version 2 only.
                    "oneOf" | "anyOf" | "nullable" | "default" => {}
                    "properties" | "definitions" => {
                        let nested = value
                            .as_object()
                            .into_iter()
                            .flatten()
                            .map(|(name, schema)| (name.clone(), schema_v2(schema)))
                            .collect::<Map<_, _>>();
                        out.insert(key.clone(), nested.into());
                    }
                    "items" | "additionalProperties" | "not" => {
                        out.insert(key.clone(), schema_v2(value));
                    }
                    _ => {
                        out.insert(key.clone(), value.clone());
                    }
                }
            }
            let alternatives = fields.contains_key("oneOf") || fields.contains_key("anyOf");
            if alternatives && !out.contains_key("type") && !out.contains_key("$ref") {
                out.insert("type".into(), "string".into());
            }
            out.into()
        }
        other => other.clone(),
    }
}

fn parameter_v2(parameter: &Value) -> Value {
    let mut out = parameter.as_object().cloned().unwrap_or_default();
    if let Some(Value::Object(schema)) = out.remove("schema") {
        out.extend(schema);
    }
    out.into()
}

fn parameters_v2(parameters: Option<&Value>) -> Vec<Value> {
    let list = parameters.and_then(Value::as_array);
    list.into_iter().flatten().map(parameter_v2).collect()
}

fn content_types(content: Option<&Value>) -> Vec<Value> {
    let types = content.and_then(Value::as_object);
    types
        .into_iter()
        .flatten()
        .map(|(t, _)| t.clone().into())
        .collect()
}

fn content_schema(content: Option<&Value>) -> Option<Value> {
    let (_, first) = content?.as_object()?.iter().next()?;
    first.get("schema").map(schema_v2)
}

fn operation_v2(operation: &Value) -> Value {
    let mut out = Map::new();
    for (key, value) in operation.as_object().into_iter().flatten() {
        if !matches!(key.as_str(), "parameters" | "requestBody" | "responses") {
            out.insert(key.clone(), value.clone());
        }
    }
    let mut parameters = parameters_v2(operation.get("parameters"));
    if let Some(body) = operation.get("requestBody") {
        let content = body.get("content");
        out.insert("consumes".into(), content_types(content).into());
        let mut parameter = json!({"name": "body", "in": "body", "required": true});
        if let Some(schema) = content_schema(content) {
            parameter["schema"] = schema;
        }
        parameters.insert(0, parameter);
    }
    if !parameters.is_empty() {
        out.insert("parameters".into(), parameters.into());
    }
    let mut produces = Vec::new();
    let mut responses = Map::new();
    for (code, response) in operation
        .get("responses")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        let content = response.get("content");
        for media_type in content_types(content) {
            if !produces.contains(&media_type) {
                produces.push(media_type);
            }
        }
        let mut entry =
            json!({"description": response.get("description").cloned().unwrap_or_default()});
        if let Some(schema) = content_schema(content) {
            entry["schema"] = schema;
        }
        responses.insert(code.clone(), entry);
    }
    out.insert("produces".into(), produces.into());
    out.insert("responses".into(), responses.into());
    out.insert("schemes".into(), json!(["https"]));
    out.into()
}

fn path_v2(item: &Value) -> Value {
    let mut out = Map::new();
    for (key, value) in item.as_object().into_iter().flatten() {
        if METHODS.contains(&key.as_str()) {
            out.insert(key.clone(), operation_v2(value));
        } else if key == "parameters" {
            out.insert(key.clone(), parameters_v2(Some(value)).into());
        }
    }
    out.into()
}

fn main() -> Result<(), Error> {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let out = PathBuf::from(env::var("OUT_DIR")?);
    let vendored = manifest.join(VENDORED);
    println!("cargo:rerun-if-changed={}", vendored.display());
    let enums = manifest.join(ENUMS);
    println!("cargo:rerun-if-changed={}", enums.display());
    let enums: Map<String, Value> = serde_json::from_slice(&fs::read(enums)?)?;
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/gzip.rs");

    let mut documents = BTreeMap::new();
    for entry in fs::read_dir(&vendored)? {
        let file = entry?.file_name().to_string_lossy().into_owned();
        if let Some(path) = served_path(&file) {
            let mut document: Value = serde_json::from_slice(&fs::read(vendored.join(&file))?)?;
            for section in ["/paths", "/components/schemas"] {
                let section = document.pointer_mut(section).and_then(Value::as_object_mut);
                if let Some(section) = section {
                    section.retain(|name, _| !NOT_SERVED.contains(&name.as_str()));
                }
            }
            let schemas = document.pointer_mut("/components/schemas");
            for (name, schema) in schemas.and_then(Value::as_object_mut).into_iter().flatten() {
                let additions = enums.get(name).and_then(Value::as_object);
                for (property, additions) in additions.into_iter().flatten() {
                    if let Some(schema) = schema["properties"].get_mut(property) {
                        enumerate(schema, additions);
                    }
                }
            }
            documents.insert(path, document);
        }
    }

    let mut table = String::from("pub(crate) static V3: &[(&str, &str, &[u8])] = &[\n");
    let mut paths = Map::new();
    let mut definitions = Map::new();
    for (index, (path, document)) in documents.iter().enumerate() {
        let json = serde_json::to_vec(document)?;
        let file = out.join(format!("openapi-v3-{index}.json.gz"));
        write(&file, &gzip::gzip(&json))?;
        writeln!(
            table,
            "    ({path:?}, {:?}, include_bytes!({file:?})),",
            hash(&json)
        )?;
        for (name, item) in document["paths"].as_object().into_iter().flatten() {
            paths.insert(name.clone(), path_v2(item));
        }
        let schemas = document
            .pointer("/components/schemas")
            .and_then(Value::as_object);
        for (name, schema) in schemas.into_iter().flatten() {
            definitions.insert(name.clone(), schema_v2(schema));
        }
    }
    table.push_str("];\n");

    let v2 = serde_json::to_vec(&json!({
        "swagger": "2.0",
        "info": {"title": "Kubernetes", "version": "v1.38.0"},
        "paths": paths,
        "definitions": definitions,
        "securityDefinitions": {
            "BearerToken": {
                "description": "Bearer Token authentication",
                "type": "apiKey",
                "name": "authorization",
                "in": "header",
            },
        },
        "security": [{"BearerToken": []}],
    }))?;
    let file = out.join("openapi-v2.json.gz");
    write(&file, &gzip::gzip(&v2))?;
    writeln!(
        table,
        "pub(crate) static V2: (&str, &[u8]) = ({:?}, include_bytes!({file:?}));",
        hash(&v2)
    )?;
    write(&out.join("openapi.rs"), table.as_bytes())?;
    Ok(())
}

fn write(path: &Path, contents: &[u8]) -> Result<(), Error> {
    fs::write(path, contents).map_err(|e| format!("{}: {e}", path.display()).into())
}
