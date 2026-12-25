//! Generates the built-in schema tables from the vendored upstream inputs:
//! OpenAPI v3 documents (structure), `generated.proto` files (wire format)
//! and discovery documents (resources).

use std::collections::{BTreeMap, HashMap};
use std::fmt::{Debug, Write as _};
use std::path::{Path, PathBuf};
use std::{env, fs};

use serde_json::{Map, Value};

#[allow(
    dead_code,
    reason = "the crate uses more of these modules than the generator"
)]
#[path = "src/schema"]
mod schema {
    pub mod builder;
    pub mod table;
}

use schema::builder::Builder;
use schema::table::{
    Group, GroupVersion, Kind, KindEntry, NONE, ProtoType, Resource, Span, VERBS, field_flags,
};

type Error = Box<dyn std::error::Error>;

const VENDOR: &str = "../../vendor/kubernetes/v1.38.0";
const SUPPLEMENT: &str = "src/schema/supplement.json";
/// Deprecated core resources of the discovery documents that are not served.
const NOT_SERVED: [&str; 1] = ["componentstatuses"];
/// Definitions that upstream serves as JSON only.
const NO_PROTO: [&str; 5] = [
    "io.k8s.apimachinery.pkg.version.Info",
    "io.k8s.apimachinery.pkg.apis.meta.v1.Table",
    "io.k8s.apimachinery.pkg.apis.meta.v1.TableColumnDefinition",
    "io.k8s.apimachinery.pkg.apis.meta.v1.TableRow",
    "io.k8s.apimachinery.pkg.apis.meta.v1.TableRowCondition",
];

/// Messages whose Go marshaller is written by hand; each is a special kind.
const HAND_WRITTEN: [&str; 5] = [
    "k8s.io.apimachinery.pkg.api.resource.Quantity",
    "k8s.io.apimachinery.pkg.api.resource.QuantityValue",
    "k8s.io.apimachinery.pkg.apis.meta.v1.FieldsV1",
    "k8s.io.apimachinery.pkg.apis.meta.v1.MicroTime",
    "k8s.io.apimachinery.pkg.apis.meta.v1.Time",
];

fn main() -> Result<(), Error> {
    let vendor = Path::new(&env::var("CARGO_MANIFEST_DIR")?).join(VENDOR);
    for input in ["openapi-v3", "proto", "proto-optional.txt", "discovery"] {
        println!("cargo:rerun-if-changed={}", vendor.join(input).display());
    }
    for input in [
        "build.rs",
        SUPPLEMENT,
        "src/schema/builder.rs",
        "src/schema/table.rs",
    ] {
        println!("cargo:rerun-if-changed={input}");
    }

    let (definitions, kinds) = read_definitions(&vendor.join("openapi-v3"))?;
    let mut builder = Builder::with_definitions(&definitions, special_kind);
    for name in definitions.keys() {
        builder.definition(name)?;
    }
    let mut messages = read_proto(&vendor.join("proto"))?;
    mark_optional(
        &mut messages,
        &fs::read_to_string(vendor.join("proto-optional.txt"))?,
    )?;
    attach_proto(&mut builder, &definitions, &messages)?;
    let registry = Registry::read(&mut builder, &kinds, &vendor.join("discovery"))?;

    let mut out = String::new();
    writeln!(out, "pub(super) static STRS: &str = {:?};", builder.strs)?;
    emit(&mut out, "NODES", "Node", &builder.nodes)?;
    emit(&mut out, "FIELDS", "Field", &builder.fields)?;
    emit(&mut out, "EXTRAS", "Extra", &builder.extras)?;
    emit(&mut out, "LISTS", "Str", &builder.lists)?;
    emit(&mut out, "SUBS", "u32", &builder.subs)?;
    emit(&mut out, "UNIONS", "Union", &builder.unions)?;
    emit(&mut out, "KINDS", "KindEntry", &registry.kinds)?;
    emit(&mut out, "GROUPS", "Group", &registry.groups)?;
    emit(&mut out, "VERSIONS", "GroupVersion", &registry.versions)?;
    emit(&mut out, "RESOURCES", "Resource", &registry.resources)?;
    fs::write(Path::new(&env::var("OUT_DIR")?).join("builtin.rs"), out)?;
    Ok(())
}

fn emit<T: Debug>(out: &mut String, name: &str, ty: &str, records: &[T]) -> Result<(), Error> {
    writeln!(
        out,
        "pub(super) static {name}: [{ty}; {}] = [",
        records.len()
    )?;
    for record in records {
        writeln!(out, "{record:?},")?;
    }
    writeln!(out, "];")?;
    Ok(())
}

fn special_kind(definition: &str) -> Option<Kind> {
    let (package, name) = definition.rsplit_once('.')?;
    Some(match (package, name) {
        ("io.k8s.apimachinery.pkg.apis.meta.v1", "Time") => Kind::Time,
        ("io.k8s.apimachinery.pkg.apis.meta.v1", "MicroTime") => Kind::MicroTime,
        ("io.k8s.apimachinery.pkg.apis.meta.v1", "FieldsV1" | "Patch") => Kind::Any,
        ("io.k8s.apimachinery.pkg.api.resource", "Quantity") => Kind::Quantity,
        ("io.k8s.apimachinery.pkg.util.intstr", "IntOrString") => Kind::IntOrString,
        ("io.k8s.apimachinery.pkg.runtime", "RawExtension") => Kind::RawExtension,
        (_, "JSON") => Kind::Any,
        (_, "JSONSchemaPropsOrBool") => Kind::SchemaOrBool,
        (_, "JSONSchemaPropsOrArray") => Kind::SchemaOrArray,
        (_, "JSONSchemaPropsOrStringArray") => Kind::SchemaOrStringArray,
        _ => return None,
    })
}

type Gvk = (String, String, String);
/// The definition each kind is registered with.
type Kinds = BTreeMap<Gvk, String>;

/// All schema definitions, and the kinds each one is registered as. A
/// definition shared by several documents is the same in each except for its
/// kinds, which are collected from all of them.
fn read_definitions(dir: &Path) -> Result<(Map<String, Value>, Kinds), Error> {
    let mut definitions = Map::new();
    let mut kinds = BTreeMap::new();
    let mut files = sorted_files(dir)?;
    files.push(SUPPLEMENT.into());
    for file in files {
        let mut document: Value = serde_json::from_slice(&fs::read(&file)?)?;
        let Some(Value::Object(schemas)) = document.pointer_mut("/components/schemas") else {
            continue;
        };
        for (name, schema) in std::mem::take(schemas) {
            for gvk in schema["x-kubernetes-group-version-kind"]
                .as_array()
                .into_iter()
                .flatten()
            {
                let part = |key: &str| gvk[key].as_str().unwrap_or_default().to_owned();
                kinds.insert((part("group"), part("version"), part("kind")), name.clone());
            }
            definitions.entry(name).or_insert(schema);
        }
    }
    Ok((definitions, kinds))
}

fn sorted_files(dir: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        files.push(entry?.path());
    }
    files.sort();
    Ok(files)
}

struct ProtoField {
    name: String,
    tag: u8,
    repeated: bool,
    /// Element or map value type; messages by full name.
    ty: String,
    /// Written only when set.
    optional: bool,
}

/// Messages by full name (`k8s.io.api.core.v1.Pod`).
type Messages = HashMap<String, Vec<ProtoField>>;

fn read_proto(dir: &Path) -> Result<Messages, Error> {
    let mut messages = Messages::new();
    let mut pending = vec![dir.to_owned()];
    while let Some(path) = pending.pop() {
        if path.is_dir() {
            pending.extend(sorted_files(&path)?);
        } else if path.extension().is_some_and(|ext| ext == "proto") {
            parse_proto(&fs::read_to_string(&path)?, &mut messages)?;
        }
    }
    Ok(messages)
}

/// Parses the subset of proto2 that `go-to-protobuf` writes: one package,
/// flat messages, one field per line.
fn parse_proto(text: &str, messages: &mut Messages) -> Result<(), Error> {
    let mut package = "";
    let mut message: Option<&mut Vec<ProtoField>> = None;
    for line in text.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix("package ") {
            package = name.trim_end_matches(';');
        } else if let Some(name) = line.strip_prefix("message ") {
            let name = format!("{package}.{}", name.trim_end_matches(" {"));
            message = Some(messages.entry(name).or_default());
        } else if line == "}" {
            message = None;
        } else if let (Some(fields), Some((declaration, tag))) = (
            message.as_mut(),
            line.trim_end_matches(';').split_once(" = "),
        ) && !line.starts_with("//")
        {
            let (ty, name) = declaration.rsplit_once(' ').ok_or("field without a type")?;
            let repeated = ty.starts_with("repeated ");
            let ty = ty
                .trim_start_matches("optional ")
                .trim_start_matches("repeated ");
            let ty = ty
                .strip_prefix("map<string, ")
                .map_or(ty, |value| value.trim_end_matches('>'));
            let ty = match ty.strip_prefix('.') {
                Some(absolute) => absolute.to_owned(),
                None if ty.starts_with(char::is_uppercase) => format!("{package}.{ty}"),
                None => ty.to_owned(),
            };
            fields.push(ProtoField {
                name: name.to_owned(),
                tag: tag.parse()?,
                repeated,
                ty,
                optional: false,
            });
        }
    }
    Ok(())
}

/// Applies the list of fields the Go marshallers write only when set, given
/// as lines of a message name followed by field numbers.
fn mark_optional(messages: &mut Messages, list: &str) -> Result<(), Error> {
    let mut listed = HAND_WRITTEN.len();
    for line in list.lines() {
        let mut words = line.split(' ');
        let Some(fields) = words.next().and_then(|name| messages.get_mut(name)) else {
            continue;
        };
        listed += 1;
        for tag in words {
            let tag: u8 = tag.parse()?;
            fields
                .iter_mut()
                .find(|f| f.tag == tag)
                .ok_or_else(|| format!("{line}: no field {tag}"))?
                .optional = true;
        }
    }
    if listed != messages.len() || HAND_WRITTEN.iter().any(|m| !messages.contains_key(*m)) {
        return Err("the optional-field list does not cover every protobuf message".into());
    }
    Ok(())
}

fn proto_message(definition: &str) -> String {
    let path = definition.strip_prefix("io.k8s.").unwrap_or(definition);
    format!(
        "k8s.io.{}",
        path.replace('-', "_")
            .replace("apiextensions_apiserver", "apiextensions_api")
    )
}

fn attach_proto(
    builder: &mut Builder<'_>,
    definitions: &Map<String, Value>,
    messages: &Messages,
) -> Result<(), Error> {
    for (name, schema) in definitions {
        if special_kind(name).is_some() || NO_PROTO.contains(&name.as_str()) {
            continue;
        }
        let message = proto_message(name);
        if !messages.contains_key(&message) {
            return Err(format!("{name} has no protobuf message {message}").into());
        }
        let properties: Vec<&str> = schema["properties"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, _)| k.as_str())
            .collect();
        let span = builder.nodes[builder.named[name] as usize].fields;
        for at in span.range() {
            let json_name = builder.strs[builder.fields[at].name.range()].to_owned();
            let Some((path, field)) = proto_path(messages, &message, &json_name, &properties)
            else {
                // Type information is not part of a message; the envelope carries it.
                if json_name == "apiVersion" || json_name == "kind" {
                    continue;
                }
                return Err(format!("{name}.{json_name} has no protobuf field").into());
            };
            let wrapped = messages.get(&field.ty).is_some_and(|fields| {
                matches!(fields.as_slice(), [only] if only.repeated && only.name == "items")
            });
            let target = &mut builder.fields[at];
            target.proto_path = path;
            target.proto = if wrapped {
                ProtoType::String
            } else {
                proto_type(&field.ty)?
            };
            if wrapped {
                target.flags |= field_flags::PROTO_WRAPPED;
            }
            if field.optional {
                target.flags |= field_flags::PROTO_OPTIONAL;
            }
        }
    }
    Ok(())
}

/// Finds the protobuf field for a JSON field: by name, else inside a field that JSON inlines into the parent.
/// An inlined message is embedded by value, so it is never optional.
fn proto_path<'m>(
    messages: &'m Messages,
    message: &str,
    json_name: &str,
    siblings: &[&str],
) -> Option<([u8; 3], &'m ProtoField)> {
    let fields = messages.get(message)?;
    if let Some(field) = fields.iter().find(|f| same_name(&f.name, json_name)) {
        return Some(([field.tag, 0, 0], field));
    }
    fields
        .iter()
        .filter(|inline| !inline.optional && !siblings.iter().any(|s| same_name(&inline.name, s)))
        .find_map(|inline| {
            let ([first, second, third], field) = proto_path(messages, &inline.ty, json_name, &[])?;
            (third == 0).then_some(([inline.tag, first, second], field))
        })
}

/// Protobuf names are derived from Go names, so they can differ from the
/// JSON name in case and lack its punctuation (`$ref`, `x-kubernetes-...`).
fn same_name(proto: &str, json: &str) -> bool {
    let letters = |s: &str| -> String {
        s.chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect()
    };
    letters(proto) == letters(json)
}

fn proto_type(ty: &str) -> Result<ProtoType, Error> {
    Ok(match ty {
        "bool" => ProtoType::Bool,
        "int32" => ProtoType::Int32,
        "int64" => ProtoType::Int64,
        "uint32" => ProtoType::Uint32,
        "uint64" => ProtoType::Uint64,
        "double" => ProtoType::Double,
        "float" => ProtoType::Float,
        "string" => ProtoType::String,
        "bytes" => ProtoType::Bytes,
        message if message.contains('.') => ProtoType::Message,
        other => return Err(format!("unsupported protobuf type {other}").into()),
    })
}

#[derive(Default)]
struct Registry {
    kinds: Vec<KindEntry>,
    groups: Vec<Group>,
    versions: Vec<GroupVersion>,
    resources: Vec<Resource>,
}

impl Registry {
    fn read(builder: &mut Builder<'_>, kinds: &Kinds, dir: &Path) -> Result<Self, Error> {
        let mut registry = Self::default();
        for ((group, version, kind), definition) in kinds {
            registry.kinds.push(KindEntry {
                group: builder.intern(group),
                version: builder.intern(version),
                kind: builder.intern(kind),
                node: builder.named[definition],
            });
        }

        let read = |file: &str| -> Result<Value, Error> {
            Ok(serde_json::from_slice(&fs::read(dir.join(file))?)?)
        };
        let core = serde_json::json!({
            "name": "",
            "versions": [{ "version": "v1" }],
            "preferredVersion": { "version": "v1" },
        });
        let named = read("apis.json")?;
        for group in std::iter::once(&core).chain(named["groups"].as_array().into_iter().flatten())
        {
            let name = group["name"].as_str().unwrap_or_default();
            let start = registry.versions.len();
            let mut preferred = 0;
            for entry in group["versions"].as_array().into_iter().flatten() {
                let version = entry["version"].as_str().unwrap_or_default();
                if group["preferredVersion"]["version"] == version {
                    preferred = registry.versions.len() - start;
                }
                let file = if name.is_empty() {
                    format!("api__{version}.json")
                } else {
                    format!("apis__{name}__{version}.json")
                };
                let resources = registry.resources(builder, kinds, name, version, &read(&file)?)?;
                registry.versions.push(GroupVersion {
                    group: builder.intern(name),
                    version: builder.intern(version),
                    resources,
                });
            }
            registry.groups.push(Group {
                name: builder.intern(name),
                versions: span(start, registry.versions.len()),
                preferred: u32::try_from(preferred)?,
            });
        }
        Ok(registry)
    }

    fn resources(
        &mut self,
        builder: &mut Builder<'_>,
        kinds: &Kinds,
        group: &str,
        version: &str,
        list: &Value,
    ) -> Result<Span, Error> {
        let mut entries: Vec<&Value> = list["resources"].as_array().into_iter().flatten().collect();
        entries.retain(|entry| {
            let name = entry["name"].as_str().unwrap_or_default();
            !(group.is_empty() && NOT_SERVED.contains(&name))
        });
        entries.sort_by_key(|entry| entry["name"].as_str());
        let start = self.resources.len();
        for entry in entries {
            let text = |key: &str| entry[key].as_str().unwrap_or_default();
            let texts = |key: &str| -> Vec<&str> {
                entry[key]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect()
            };
            let kind_group = entry["group"].as_str().unwrap_or(group);
            let kind_version = entry["version"].as_str().unwrap_or(version);
            let mut verbs = 0;
            for verb in texts("verbs") {
                let bit = VERBS
                    .iter()
                    .position(|v| *v == verb)
                    .ok_or("unknown verb")?;
                verbs |= 1 << bit;
            }
            let gvk = (
                kind_group.to_owned(),
                kind_version.to_owned(),
                text("kind").to_owned(),
            );
            self.resources.push(Resource {
                name: builder.intern(text("name")),
                singular: builder.intern(text("singularName")),
                kind_group: builder.intern(kind_group),
                kind_version: builder.intern(kind_version),
                kind: builder.intern(text("kind")),
                namespaced: entry["namespaced"] == true,
                verbs,
                short_names: builder.list(texts("shortNames")),
                categories: builder.list(texts("categories")),
                storage_version_hash: builder.intern(text("storageVersionHash")),
                node: kinds
                    .get(&gvk)
                    .map_or(NONE, |definition| builder.named[definition]),
            });
        }
        Ok(span(start, self.resources.len()))
    }
}

fn span(start: usize, end: usize) -> Span {
    Span {
        start: start as u32,
        len: (end - start) as u32,
    }
}
