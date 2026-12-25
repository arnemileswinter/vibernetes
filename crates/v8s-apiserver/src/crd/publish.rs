//! What definitions publish about the resources they define: discovery entries and
//! OpenAPI documents.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value, json};

use super::types::{Definition, Version};

const V2_REFS: &str = "#/definitions/";
const V3_REFS: &str = "#/components/schemas/";
const META: &str = "io.k8s.apimachinery.pkg.apis.meta.v1.";
const SCALE: &str = "io.k8s.api.autoscaling.v1.Scale";

const API_VERSION: &str = "APIVersion defines the versioned schema of this representation of an object. Servers should convert recognized schemas to the latest internal value, and may reject unrecognized values. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#resources";
const KIND: &str = "Kind is a string value representing the REST resource this object represents. Servers may infer this from the endpoint the client submits requests to. Cannot be updated. In CamelCase. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#types-kinds";
const EMBEDDED_API_VERSION: &str = "apiVersion defines the versioned schema of this representation of an object. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#resources";
const EMBEDDED_KIND: &str = "kind is a string value representing the type of this object. In CamelCase. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#types-kinds";
const OBJECT_METADATA: &str = "Standard object's metadata. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#metadata";
const LIST_METADATA: &str = "Standard list metadata. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#types-kinds";

/// Which OpenAPI version a document is written for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    V2,
    V3,
}

impl Flavor {
    fn reference(self, name: &str) -> String {
        match self {
            Self::V2 => format!("{V2_REFS}{name}"),
            Self::V3 => format!("{V3_REFS}{name}"),
        }
    }
}

/// `v1`, `v2beta1`, `v1alpha3`: (major, stage, minor), where stage orders alpha, beta, GA.
fn kube_version(version: &str) -> Option<(u64, u8, u64)> {
    let rest = version.strip_prefix('v')?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let major = rest[..digits].parse().ok()?;
    let rest = &rest[digits..];
    if rest.is_empty() {
        return Some((major, 2, 0));
    }
    let (stage, minor) = if let Some(minor) = rest.strip_prefix("beta") {
        (1, minor)
    } else {
        (0, rest.strip_prefix("alpha")?)
    };
    if minor.is_empty() || !minor.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((major, stage, minor.parse().ok()?))
}

/// Orders versions the way discovery lists them: GA before beta before alpha, newer
/// first, and names that are not Kubernetes-like versions last, by name.
pub fn by_priority(a: &str, b: &str) -> Ordering {
    match (kube_version(a), kube_version(b)) {
        (Some((major_a, stage_a, minor_a)), Some((major_b, stage_b, minor_b))) => {
            (stage_b, major_b, minor_b).cmp(&(stage_a, major_a, minor_a))
        }
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => a.cmp(b),
    }
}

/// The name of a kind's schema among the definitions of an OpenAPI document.
#[must_use]
pub fn model_name(group: &str, version: &str, kind: &str) -> String {
    let mut parts: Vec<&str> = group.split('.').collect();
    parts.reverse();
    format!("{}.{version}.{kind}", parts.join("."))
}

fn storage_version_hash(group: &str, version: &str, kind: &str) -> String {
    let digest = v8s_crypto::digest::sha256(format!("{group}/{version}/{kind}").as_bytes());
    STANDARD.encode(&digest[..8])
}

fn verbs<S>(crd: &Definition<S>) -> &'static [&'static str] {
    if crd.condition_is_true("Terminating") {
        &["delete", "deletecollection", "get", "list", "watch"]
    } else {
        &[
            "delete",
            "deletecollection",
            "get",
            "list",
            "patch",
            "create",
            "update",
            "watch",
        ]
    }
}

const SUBRESOURCE_VERBS: [&str; 3] = ["get", "patch", "update"];

/// The discovery entries of one served version of a definition.
pub struct Entries {
    /// `APIResource` objects: the resource, then its subresources.
    pub legacy: Vec<Value>,
    /// An `APIResourceDiscovery` object of the aggregated form.
    pub aggregated: Value,
}

pub fn entries<S>(crd: &Definition<S>, version: &Version<S>) -> Entries {
    let names = &crd.status.accepted_names;
    let group = crd.spec.group.as_str();
    let namespaced = crd.spec.scope == "Namespaced";
    let verbs = verbs(crd);

    let mut resource = json!({
        "name": names.plural,
        "singularName": names.singular,
        "namespaced": namespaced,
        "kind": names.kind,
        "verbs": verbs,
    });
    if let Some(storage) = crd.storage_version().filter(|version| version.served) {
        resource["storageVersionHash"] =
            storage_version_hash(group, &storage.name, &crd.spec.names.kind).into();
    }
    let mut aggregated = json!({
        "resource": names.plural,
        "responseKind": {"group": group, "version": version.name, "kind": names.kind},
        "scope": if namespaced { "Namespaced" } else { "Cluster" },
        "singularResource": names.singular,
        "verbs": verbs,
    });
    for (key, values) in [
        ("shortNames", &names.short_names),
        ("categories", &names.categories),
    ] {
        if !values.is_empty() {
            resource[key] = json!(values);
            aggregated[key] = json!(values);
        }
    }

    let mut legacy = vec![resource];
    let mut subresources = Vec::new();
    let declared = version.subresources.as_ref();
    if declared.is_some_and(|s| s.status.is_some()) {
        legacy.push(json!({
            "name": format!("{}/status", names.plural),
            "singularName": "",
            "namespaced": namespaced,
            "kind": names.kind,
            "verbs": SUBRESOURCE_VERBS,
        }));
        subresources.push(json!({
            "subresource": "status",
            "responseKind": {"group": group, "version": version.name, "kind": names.kind},
            "verbs": SUBRESOURCE_VERBS,
        }));
    }
    if declared.is_some_and(|s| s.scale.is_some()) {
        legacy.push(json!({
            "name": format!("{}/scale", names.plural),
            "singularName": "",
            "namespaced": namespaced,
            "group": "autoscaling",
            "version": "v1",
            "kind": "Scale",
            "verbs": SUBRESOURCE_VERBS,
        }));
        subresources.push(json!({
            "subresource": "scale",
            "responseKind": {"group": "autoscaling", "version": "v1", "kind": "Scale"},
            "verbs": SUBRESOURCE_VERBS,
        }));
    }
    if !subresources.is_empty() {
        aggregated["subresources"] = subresources.into();
    }
    Entries { legacy, aggregated }
}

/// One served version of a group, with the entries of every definition serving it.
#[derive(Debug, Clone, PartialEq)]
pub struct PublishedVersion {
    pub version: String,
    /// `APIResource` objects, as `/apis/<group>/<version>` lists them.
    pub resources: Vec<Value>,
    /// `APIResourceDiscovery` objects of the aggregated form.
    pub aggregated: Vec<Value>,
    /// Changes whenever a definition served at this group version changes: an entity
    /// tag for the OpenAPI document of the group version.
    pub hash: String,
}

/// A group that definitions serve, its versions in discovery order.
#[derive(Debug, Clone, PartialEq)]
pub struct PublishedGroup {
    pub name: String,
    pub versions: Vec<PublishedVersion>,
}

/// Everything discovery says about custom resources.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Published {
    pub groups: Vec<PublishedGroup>,
    /// Changes whenever anything published changes.
    pub hash: String,
}

fn group_version(group: &str, version: &str) -> Value {
    json!({"groupVersion": format!("{group}/{version}"), "version": version})
}

impl PublishedGroup {
    /// The `APIGroup` object of `/apis` and `/apis/<group>`.
    #[must_use]
    pub fn api_group(&self) -> Value {
        let versions: Vec<Value> = self
            .versions
            .iter()
            .map(|v| group_version(&self.name, &v.version))
            .collect();
        json!({
            "name": self.name,
            "preferredVersion": versions.first().cloned().unwrap_or(Value::Null),
            "versions": versions,
        })
    }

    /// The `APIResourceList` object of `/apis/<group>/<version>`.
    #[must_use]
    pub fn api_resource_list(&self, version: &str) -> Option<Value> {
        let found = self.versions.iter().find(|v| v.version == version)?;
        Some(json!({
            "kind": "APIResourceList",
            "apiVersion": "v1",
            "groupVersion": format!("{}/{version}", self.name),
            "resources": found.resources,
        }))
    }

    /// The `APIGroupDiscovery` object of the aggregated form.
    #[must_use]
    pub fn aggregated(&self) -> Value {
        let versions: Vec<Value> = self
            .versions
            .iter()
            .map(|v| {
                json!({
                    "version": v.version,
                    "resources": v.aggregated,
                    "freshness": "Current",
                })
            })
            .collect();
        json!({"metadata": {"name": self.name}, "versions": versions})
    }
}

fn hash_of(parts: impl IntoIterator<Item = impl Hash>) -> String {
    let mut hasher = DefaultHasher::new();
    for part in parts {
        part.hash(&mut hasher);
    }
    format!("{:016X}", hasher.finish())
}

/// Collects what served definitions publish.
#[derive(Default)]
pub struct Publisher<'a> {
    /// By group, then by version.
    groups: BTreeMap<String, BTreeMap<String, Vec<Served<'a>>>>,
}

/// What one definition serves at one version.
struct Served<'a> {
    entries: Entries,
    name: &'a str,
    uid: &'a str,
    resource_version: &'a str,
}

impl<'a> Publisher<'a> {
    pub fn add<S>(&mut self, crd: &'a Definition<S>) {
        for version in crd.spec.versions.iter().filter(|v| v.served) {
            self.groups
                .entry(crd.spec.group.clone())
                .or_default()
                .entry(version.name.clone())
                .or_default()
                .push(Served {
                    entries: entries(crd, version),
                    name: &crd.metadata.name,
                    uid: &crd.metadata.uid,
                    resource_version: &crd.metadata.resource_version,
                });
        }
    }

    #[must_use]
    pub fn finish(self) -> Published {
        let mut all = Vec::new();
        let groups = self
            .groups
            .into_iter()
            .map(|(name, versions)| {
                let mut versions: Vec<PublishedVersion> = versions
                    .into_iter()
                    .map(|(version, mut definitions)| {
                        definitions.sort_by(|a, b| a.name.cmp(b.name));
                        let hash = hash_of(
                            definitions
                                .iter()
                                .map(|d| (d.name, d.uid, d.resource_version)),
                        );
                        all.push((name.clone(), version.clone(), hash.clone()));
                        let mut resources = Vec::new();
                        let mut aggregated = Vec::new();
                        for served in definitions {
                            resources.extend(served.entries.legacy);
                            aggregated.push(served.entries.aggregated);
                        }
                        PublishedVersion {
                            version,
                            resources,
                            aggregated,
                            hash,
                        }
                    })
                    .collect();
                versions.sort_by(|a, b| by_priority(&a.version, &b.version));
                PublishedGroup { name, versions }
            })
            .collect();
        Published {
            groups,
            hash: hash_of(&all),
        }
    }
}

impl Published {
    #[must_use]
    pub fn group(&self, name: &str) -> Option<&PublishedGroup> {
        self.groups.iter().find(|g| g.name == name)
    }
}

fn flag(schema: &Map<String, Value>, key: &str) -> bool {
    schema.get(key).and_then(Value::as_bool) == Some(true)
}

fn typed(kind: &str) -> Value {
    json!({"type": kind})
}

fn is_int_or_string_pattern(schema: &Map<String, Value>) -> bool {
    let pattern = |any_of: Option<&Value>| {
        any_of.and_then(Value::as_array).is_some_and(|clauses| {
            matches!(clauses.as_slice(), [a, b] if *a == typed("integer") && *b == typed("string"))
        })
    };
    pattern(schema.get("anyOf"))
        || schema
            .get("allOf")
            .and_then(Value::as_array)
            .and_then(|clauses| clauses.first())
            .is_some_and(|first| pattern(first.get("anyOf")))
}

fn meta_ref(flavor: Flavor, name: &str, description: &str) -> Value {
    let reference = flavor.reference(&format!("{META}{name}"));
    match flavor {
        Flavor::V2 => json!({"description": description, "$ref": reference}),
        // A version 3 reference stands alone: what is said next to it is not read.
        Flavor::V3 => json!({"description": description, "allOf": [{"$ref": reference}]}),
    }
}

/// Whether a schema says something with a keyword: an empty text, an empty list and `false`
/// are what leaving it out means.
fn is_stated(key: &str, value: &Value) -> bool {
    match key {
        "additionalProperties" | "default" | "example" | "externalDocs" | "items" | "not" => {
            !value.is_null()
        }
        _ => match value {
            Value::Null => false,
            Value::Bool(set) => *set,
            Value::String(text) => !text.is_empty(),
            Value::Array(list) => !list.is_empty(),
            Value::Object(map) => !map.is_empty(),
            Value::Number(_) => true,
        },
    }
}

/// Removes the keywords that say nothing, in every schema below this one too.
fn drop_unstated(schema: &mut Value) {
    let Value::Object(schema) = schema else {
        return;
    };
    schema.retain(|key, value| is_stated(key, value));
    for (key, value) in schema {
        match (key.as_str(), value) {
            ("properties", Value::Object(properties)) => {
                properties.values_mut().for_each(drop_unstated);
            }
            ("allOf" | "anyOf" | "oneOf", Value::Array(clauses)) => {
                clauses.iter_mut().for_each(drop_unstated);
            }
            ("items" | "additionalProperties" | "not", nested) => drop_unstated(nested),
            ("x-kubernetes-validations", Value::Array(rules)) => {
                for rule in rules.iter_mut().filter_map(Value::as_object_mut) {
                    rule.retain(|key, value| {
                        key == "rule" || !(value.is_null() || value.as_str() == Some(""))
                    });
                }
            }
            _ => {}
        }
    }
}

/// The schema of a version as an OpenAPI document of `flavor` states it.
fn published(schema: &Value, flavor: Flavor) -> Value {
    let mut schema = schema.clone();
    drop_unstated(&mut schema);
    convert(&schema, flavor)
}

/// A structural schema as an OpenAPI document of `flavor` can state it.
fn convert(schema: &Value, flavor: Flavor) -> Value {
    let Value::Object(source) = schema else {
        return schema.clone();
    };
    let mut out = source.clone();
    if flag(&out, "x-kubernetes-int-or-string") && !is_int_or_string_pattern(&out) {
        let any_of = json!([typed("integer"), typed("string")]);
        if out.contains_key("anyOf") {
            let wrapped = json!({"anyOf": any_of});
            match out.get_mut("allOf").and_then(Value::as_array_mut) {
                Some(all_of) => all_of.insert(0, wrapped),
                None => {
                    out.insert("allOf".to_owned(), json!([wrapped]));
                }
            }
        } else {
            out.insert("anyOf".to_owned(), any_of);
        }
    }
    let preserves = flag(&out, "x-kubernetes-preserve-unknown-fields");
    if flavor == Flavor::V2 {
        for junctor in ["allOf", "anyOf", "oneOf", "not"] {
            out.remove(junctor);
        }
        if flag(&out, "nullable") {
            for key in ["type", "nullable", "items", "properties"] {
                out.remove(key);
            }
        }
        if preserves {
            out.remove("items");
            out.remove("properties");
        }
        let kind = out.get("type").and_then(Value::as_str);
        if (kind == Some("array") && !out.contains_key("items"))
            || (kind == Some("object") && preserves)
        {
            out.remove("type");
        }
        let nullable = |schema: Option<&Value>| {
            schema
                .and_then(Value::as_object)
                .is_some_and(|s| flag(s, "nullable"))
        };
        if nullable(source.get("additionalProperties")) {
            out.remove("required");
        } else if let Some(Value::Array(mut required)) = out.remove("required") {
            let properties = out.get("properties");
            required.retain(|name| {
                !nullable(
                    name.as_str()
                        .and_then(|n| properties.and_then(|p| p.get(n))),
                )
            });
            if !required.is_empty() {
                out.insert("required".to_owned(), required.into());
            }
        }
    }
    if let Some(Value::Object(properties)) = out.get_mut("properties") {
        for property in properties.values_mut() {
            *property = convert(property, flavor);
        }
    }
    for key in ["items", "additionalProperties"] {
        if let Some(nested) = out.get_mut(key).filter(|v| v.is_object()) {
            *nested = convert(nested, flavor);
        }
    }
    if flag(&out, "x-kubernetes-embedded-resource") && !(flavor == Flavor::V2 && preserves) {
        let mut properties = match out.remove("properties") {
            Some(Value::Object(properties)) => properties,
            _ => Map::new(),
        };
        properties.insert(
            "apiVersion".to_owned(),
            json!({"description": EMBEDDED_API_VERSION, "type": "string"}),
        );
        properties.insert(
            "kind".to_owned(),
            json!({"description": EMBEDDED_KIND, "type": "string"}),
        );
        properties.insert(
            "metadata".to_owned(),
            meta_ref(flavor, "ObjectMeta", OBJECT_METADATA),
        );
        out.insert("properties".to_owned(), properties.into());
        let mut required = match out.remove("required") {
            Some(Value::Array(required)) => required,
            _ => Vec::new(),
        };
        for name in ["kind", "apiVersion"] {
            if !required.iter().any(|r| r == name) {
                required.push(name.into());
            }
        }
        out.insert("required".to_owned(), required.into());
    }
    Value::Object(out)
}

fn type_meta(properties: &mut Map<String, Value>) {
    properties.insert(
        "apiVersion".to_owned(),
        json!({"description": API_VERSION, "type": "string"}),
    );
    properties.insert(
        "kind".to_owned(),
        json!({"description": KIND, "type": "string"}),
    );
}

fn selectable_fields<S>(version: &Version<S>) -> Option<Value> {
    if version.selectable_fields.is_empty() {
        return None;
    }
    Some(
        version
            .selectable_fields
            .iter()
            .map(|field| {
                let path = &field.json_path;
                json!({"fieldPath": path.strip_prefix('.').unwrap_or(path)})
            })
            .collect(),
    )
}

/// The schemas a version of a definition adds to an OpenAPI document: the kind and its
/// list kind, by model name. `schema` is the version's `openAPIV3Schema`.
#[must_use]
pub fn schemas<S>(
    crd: &Definition<S>,
    version: &Version<S>,
    schema: Option<&Value>,
    flavor: Flavor,
) -> [(String, Value); 2] {
    let group = crd.spec.group.as_str();
    let names = &crd.status.accepted_names;
    let preserves = schema
        .and_then(Value::as_object)
        .is_some_and(|s| flag(s, "x-kubernetes-preserve-unknown-fields"));
    let mut kind = match schema {
        Some(schema) if !(flavor == Flavor::V2 && preserves) => {
            let mut converted = published(schema, flavor);
            if let Some(top) = converted.as_object_mut() {
                let mut properties = match top.remove("properties") {
                    Some(Value::Object(properties)) => properties,
                    _ => Map::new(),
                };
                properties.insert(
                    "metadata".to_owned(),
                    meta_ref(flavor, "ObjectMeta", OBJECT_METADATA),
                );
                type_meta(&mut properties);
                top.insert("properties".to_owned(), properties.into());
            }
            converted
        }
        _ => typed("object"),
    };
    kind["x-kubernetes-group-version-kind"] =
        json!([{"group": group, "kind": names.kind, "version": version.name}]);

    let kind_name = model_name(group, &version.name, &names.kind);
    let mut properties = Map::new();
    properties.insert(
        "items".to_owned(),
        json!({
            "description": format!(
                "List of {}. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md",
                names.plural
            ),
            "type": "array",
            "items": {"$ref": flavor.reference(&kind_name)},
        }),
    );
    properties.insert(
        "metadata".to_owned(),
        meta_ref(flavor, "ListMeta", LIST_METADATA),
    );
    type_meta(&mut properties);
    let mut list = json!({
        "description": format!("{} is a list of {}", names.list_kind, names.kind),
        "type": "object",
        "required": ["items"],
        "properties": properties,
        "x-kubernetes-group-version-kind":
            [{"group": group, "kind": names.list_kind, "version": version.name}],
    });
    if let Some(fields) = selectable_fields(version) {
        kind["x-kubernetes-selectable-fields"] = fields.clone();
        list["x-kubernetes-selectable-fields"] = fields;
    }
    [
        (kind_name, kind),
        (model_name(group, &version.name, &names.list_kind), list),
    ]
}

fn title(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// `cert-manager.io` as `certManagerIo`; the `.k8s.io` suffix does not count.
fn camel_group(group: &str) -> String {
    let group = group.strip_suffix(".k8s.io").unwrap_or(group);
    group
        .split(['.', '-'])
        .enumerate()
        .map(|(i, part)| if i == 0 { part.to_owned() } else { title(part) })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Payload {
    Kind,
    List,
    Scale,
    Status,
}

struct Route {
    suffix: &'static str,
    method: &'static str,
    action: &'static str,
    verb: &'static str,
    answer: Payload,
    /// What the request body is: a payload, or `Patch` or `DeleteOptions` of meta/v1.
    reads: Option<Result<Payload, &'static str>>,
}

const fn route(
    suffix: &'static str,
    method: &'static str,
    action: &'static str,
    verb: &'static str,
    answer: Payload,
    reads: Option<Result<Payload, &'static str>>,
) -> Route {
    Route {
        suffix,
        method,
        action,
        verb,
        answer,
        reads,
    }
}

const COLLECTION: [Route; 3] = [
    route("", "get", "list", "list", Payload::List, None),
    route(
        "",
        "post",
        "post",
        "create",
        Payload::Kind,
        Some(Ok(Payload::Kind)),
    ),
    route(
        "",
        "delete",
        "deletecollection",
        "deletecollection",
        Payload::Status,
        None,
    ),
];

const fn object_routes(suffix: &'static str, answer: Payload) -> [Route; 3] {
    [
        route(suffix, "get", "get", "read", answer, None),
        route(suffix, "put", "put", "replace", answer, Some(Ok(answer))),
        route(
            suffix,
            "patch",
            "patch",
            "patch",
            answer,
            Some(Err("Patch")),
        ),
    ]
}

const OBJECT: [Route; 3] = object_routes("/{name}", Payload::Kind);
const DELETE: Route = route(
    "/{name}",
    "delete",
    "delete",
    "delete",
    Payload::Status,
    Some(Err("DeleteOptions")),
);
const STATUS: [Route; 3] = object_routes("/{name}/status", Payload::Kind);
const SCALE_ROUTES: [Route; 3] = object_routes("/{name}/scale", Payload::Scale);

const PATCH_TYPES: [&str; 3] = [
    "application/json-patch+json",
    "application/merge-patch+json",
    "application/apply-patch+yaml",
];
const BODY_TYPES: [&str; 2] = ["application/json", "application/yaml"];

fn query_parameters(action: &str) -> &'static [(&'static str, &'static str)] {
    match action {
        "get" => &[("resourceVersion", "string")],
        "list" | "deletecollection" => &[
            ("allowWatchBookmarks", "boolean"),
            ("continue", "string"),
            ("fieldSelector", "string"),
            ("labelSelector", "string"),
            ("limit", "integer"),
            ("resourceVersion", "string"),
            ("resourceVersionMatch", "string"),
            ("sendInitialEvents", "boolean"),
            ("shardSelector", "string"),
            ("timeoutSeconds", "integer"),
            ("watch", "boolean"),
        ],
        "put" | "post" => &[
            ("dryRun", "string"),
            ("fieldManager", "string"),
            ("fieldValidation", "string"),
        ],
        "patch" => &[
            ("dryRun", "string"),
            ("fieldManager", "string"),
            ("fieldValidation", "string"),
            ("force", "boolean"),
        ],
        "delete" => &[
            ("dryRun", "string"),
            ("gracePeriodSeconds", "integer"),
            (
                "ignoreStoreReadErrorWithClusterBreakingPotential",
                "boolean",
            ),
            ("orphanDependents", "boolean"),
            ("propagationPolicy", "string"),
        ],
        _ => &[],
    }
}

struct Paths<'a> {
    group: &'a str,
    version: &'a str,
    kind: &'a str,
    list_kind: &'a str,
    namespaced: bool,
    flavor: Flavor,
}

impl Paths<'_> {
    fn model(&self, payload: Payload) -> String {
        match payload {
            Payload::Kind => model_name(self.group, self.version, self.kind),
            Payload::List => model_name(self.group, self.version, self.list_kind),
            Payload::Scale => SCALE.to_owned(),
            Payload::Status => format!("{META}Status"),
        }
    }

    fn description(&self, route: &Route) -> String {
        let kind = self.kind;
        let sub = route
            .suffix
            .rsplit('/')
            .next()
            .filter(|s| !s.starts_with('{'));
        let of = sub.map_or_else(String::new, |s| format!(" {s} of"));
        let article = match kind.chars().next().map(|c| c.to_ascii_lowercase()) {
            Some('a' | 'e' | 'i' | 'o' | 'u') => " an ",
            _ => " a ",
        };
        match route.verb {
            "list" => format!("list{of} objects of kind {kind}"),
            "read" | "replace" => format!("{}{of} the specified {kind}", route.verb),
            "patch" => format!("partially update{of} the specified {kind}"),
            "deletecollection" => format!("delete collection of {kind}"),
            verb => format!("{verb}{of}{article}{kind}"),
        }
    }

    fn operation_id(&self, route: &Route, all_namespaces: bool) -> String {
        let scope = if self.namespaced && !all_namespaces {
            "Namespaced"
        } else {
            ""
        };
        let sub = route
            .suffix
            .rsplit('/')
            .next()
            .filter(|s| !s.starts_with('{'));
        let tail = if all_namespaces {
            "ForAllNamespaces"
        } else {
            ""
        };
        format!(
            "{}{}{}{scope}{}{}{tail}",
            route.verb,
            title(&camel_group(self.group)),
            title(self.version),
            self.kind,
            sub.map(title).unwrap_or_default(),
        )
    }

    fn operation(&self, route: &Route, all_namespaces: bool) -> Value {
        let flavor = self.flavor;
        let schema = |name: &str| json!({"$ref": flavor.reference(name)});
        let answer = schema(&self.model(route.answer));
        let produces = BODY_TYPES;
        let codes: &[(&str, &str)] = match route.action {
            "post" => &[("200", "OK"), ("201", "Created"), ("202", "Accepted")],
            "put" => &[("200", "OK"), ("201", "Created")],
            "delete" => &[("200", "OK"), ("202", "Accepted")],
            _ => &[("200", "OK")],
        };
        let mut responses = Map::new();
        for (code, description) in codes {
            let response = match flavor {
                Flavor::V2 => json!({"description": description, "schema": answer}),
                Flavor::V3 => {
                    let content: Map<String, Value> = produces
                        .iter()
                        .map(|media| ((*media).to_owned(), json!({"schema": answer})))
                        .collect();
                    json!({"description": description, "content": content})
                }
            };
            responses.insert((*code).to_owned(), response);
        }
        responses.insert("401".to_owned(), json!({"description": "Unauthorized"}));

        let mut parameters: Vec<Value> = query_parameters(route.action)
            .iter()
            .map(|(name, kind)| match flavor {
                Flavor::V2 => {
                    json!({"name": name, "in": "query", "type": kind, "uniqueItems": true})
                }
                Flavor::V3 => json!({"name": name, "in": "query", "schema":
                    {"type": kind, "uniqueItems": true}}),
            })
            .collect();
        let consumes: &[&str] = match route.reads {
            Some(Err("Patch")) => &PATCH_TYPES,
            _ => &BODY_TYPES,
        };
        let body = route.reads.map(|reads| {
            schema(&match reads {
                Ok(payload) => self.model(payload),
                Err(meta) => format!("{META}{meta}"),
            })
        });
        let required = route.action != "delete";
        let mut operation = json!({
            "description": self.description(route),
            "operationId": self.operation_id(route, all_namespaces),
            "tags": [format!("{}_{}", camel_group(self.group), self.version)],
            "x-kubernetes-action": route.action,
            "x-kubernetes-group-version-kind":
                {"group": self.group, "kind": self.kind, "version": self.version},
        });
        match flavor {
            Flavor::V2 => {
                if let Some(body) = body {
                    parameters.insert(
                        0,
                        json!({"name": "body", "in": "body", "required": required,
                            "schema": body}),
                    );
                }
                operation["consumes"] = json!(consumes);
                operation["produces"] = json!(produces);
                operation["schemes"] = json!(["https"]);
            }
            Flavor::V3 => {
                if let Some(body) = body {
                    let content: Map<String, Value> = consumes
                        .iter()
                        .map(|media| ((*media).to_owned(), json!({"schema": body})))
                        .collect();
                    operation["requestBody"] = json!({"content": content, "required": required});
                }
            }
        }
        operation["parameters"] = parameters.into();
        operation["responses"] = responses.into();
        operation
    }

    fn path_parameters(&self, path: &str) -> Vec<Value> {
        let mut parameters = Vec::new();
        let mut add = |name: &str, description: String| {
            parameters.push(match self.flavor {
                Flavor::V2 => json!({"name": name, "in": "path", "description": description,
                    "required": true, "type": "string", "uniqueItems": true}),
                Flavor::V3 => json!({"name": name, "in": "path", "description": description,
                    "required": true, "schema": {"type": "string", "uniqueItems": true}}),
            });
        };
        if path.contains("{name}") {
            add("name", format!("name of the {}", self.kind));
        }
        if path.contains("{namespace}") {
            add(
                "namespace",
                "object name and auth scope, such as for teams and projects".to_owned(),
            );
        }
        let pretty = "If 'true', then the output is pretty printed. Defaults to 'false' unless the user-agent indicates a browser or command-line HTTP tool (curl and wget).";
        parameters.push(match self.flavor {
            Flavor::V2 => json!({"name": "pretty", "in": "query", "description": pretty,
                "type": "string", "uniqueItems": true}),
            Flavor::V3 => json!({"name": "pretty", "in": "query", "description": pretty,
                "schema": {"type": "string", "uniqueItems": true}}),
        });
        parameters
    }
}

/// The paths a version of a definition adds to an OpenAPI document.
#[must_use]
pub fn paths<S>(crd: &Definition<S>, version: &Version<S>, flavor: Flavor) -> Map<String, Value> {
    let names = &crd.status.accepted_names;
    let builder = Paths {
        group: &crd.spec.group,
        version: &version.name,
        kind: &names.kind,
        list_kind: &names.list_kind,
        namespaced: crd.spec.scope == "Namespaced",
        flavor,
    };
    let all = format!("/apis/{}/{}/{}", crd.spec.group, version.name, names.plural);
    let root = if builder.namespaced {
        format!(
            "/apis/{}/{}/namespaces/{{namespace}}/{}",
            crd.spec.group, version.name, names.plural
        )
    } else {
        all.clone()
    };
    let mut routes: Vec<&Route> = COLLECTION.iter().chain(&OBJECT).collect();
    routes.push(&DELETE);
    let declared = version.subresources.as_ref();
    if declared.is_some_and(|s| s.status.is_some()) {
        routes.extend(&STATUS);
    }
    if declared.is_some_and(|s| s.scale.is_some()) {
        routes.extend(&SCALE_ROUTES);
    }

    let mut paths = Map::new();
    if builder.namespaced {
        let mut item = Map::new();
        item.insert("get".to_owned(), builder.operation(&COLLECTION[0], true));
        item.insert(
            "parameters".to_owned(),
            builder.path_parameters(&all).into(),
        );
        paths.insert(all, item.into());
    }
    for route in routes {
        let path = format!("{root}{}", route.suffix);
        let parameters = builder.path_parameters(&path);
        let item = paths
            .entry(path)
            .or_insert_with(|| json!({"parameters": parameters}));
        item[route.method] = builder.operation(route, false);
    }
    paths
}

/// What definitions add to an OpenAPI document.
#[derive(Debug, Default)]
pub struct OpenApiParts {
    pub paths: Map<String, Value>,
    /// Schemas by model name: `definitions` of v2, `components.schemas` of v3.
    pub schemas: Map<String, Value>,
}

fn collect_refs(value: &Value, prefix: &str, found: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                match value {
                    Value::String(target) if key == "$ref" => {
                        if let Some(name) = target.strip_prefix(prefix) {
                            found.push(name.to_owned());
                        }
                    }
                    other => collect_refs(other, prefix, found),
                }
            }
        }
        Value::Array(list) => list.iter().for_each(|v| collect_refs(v, prefix, found)),
        _ => {}
    }
}

/// The OpenAPI v3 document of one group version, from the paths and schemas of every
/// definition served there. `shared` are the schemas of the built-in kinds, of which
/// the document takes those it refers to.
#[must_use]
pub fn document_v3(parts: OpenApiParts, shared: &Map<String, Value>) -> Value {
    let OpenApiParts { paths, mut schemas } = parts;
    let paths = Value::Object(paths);
    let mut pending = Vec::new();
    collect_refs(&paths, V3_REFS, &mut pending);
    for schema in schemas.values() {
        collect_refs(schema, V3_REFS, &mut pending);
    }
    while let Some(name) = pending.pop() {
        if schemas.contains_key(&name) {
            continue;
        }
        if let Some(schema) = shared.get(&name) {
            collect_refs(schema, V3_REFS, &mut pending);
            schemas.insert(name, schema.clone());
        }
    }
    let mut components = Map::new();
    components.insert("schemas".to_owned(), Value::Object(schemas));
    let mut document = Map::new();
    document.insert("openapi".to_owned(), "3.0.0".into());
    document.insert(
        "info".to_owned(),
        json!({"title": "Kubernetes CRD Swagger", "version": "v0.1.0"}),
    );
    document.insert("paths".to_owned(), paths);
    document.insert("components".to_owned(), Value::Object(components));
    Value::Object(document)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_listed_stable_first_and_newest_first() {
        let mut versions = [
            "v1alpha1",
            "foo1",
            "v10",
            "v2",
            "v11beta2",
            "v1",
            "v12alpha1",
            "v3beta1",
            "foo10",
            "v11alpha2",
        ];
        versions.sort_by(|a, b| by_priority(a, b));
        assert_eq!(
            versions,
            [
                "v10",
                "v2",
                "v1",
                "v11beta2",
                "v3beta1",
                "v12alpha1",
                "v11alpha2",
                "v1alpha1",
                "foo1",
                "foo10",
            ]
        );
    }

    #[test]
    fn names_follow_the_upstream_conventions() {
        assert_eq!(
            model_name("stable.example.com", "v1", "CronTab"),
            "com.example.stable.v1.CronTab"
        );
        assert_eq!(camel_group("cert-manager.io"), "certManagerIo");
        assert_eq!(camel_group("snapshot.storage.k8s.io"), "snapshotStorage");
        assert_eq!(
            storage_version_hash("apps", "v1", "Deployment"),
            "8aSe+NMegvE="
        );
    }

    #[test]
    fn a_storage_version_that_is_not_served_has_no_hash() {
        let names = json!({"plural": "widgets", "singular": "widget", "kind": "Widget",
            "listKind": "WidgetList"});
        let version = |name: &str, served: bool, storage: bool| json!({"name": name, "served": served, "storage": storage});
        let hash = |storage_served: bool| {
            let crd: Definition = serde_json::from_value(json!({
                "metadata": {"name": "widgets.example.com"},
                "spec": {"group": "example.com", "scope": "Namespaced", "names": names,
                    "versions": [version("v1", true, false), version("v2", storage_served, true)]},
                "status": {"acceptedNames": names, "storedVersions": ["v2"]},
            }))
            .unwrap();
            let entries = entries(&crd, &crd.spec.versions[0]);
            entries.legacy[0].get("storageVersionHash").cloned()
        };
        let expected = storage_version_hash("example.com", "v2", "Widget");
        assert_eq!(hash(true), Some(expected.into()));
        assert_eq!(hash(false), None);
    }

    #[test]
    fn what_says_nothing_is_not_published() {
        let schema = json!({
            "type": "object",
            "description": "",
            "nullable": false,
            "required": [],
            "properties": {
                "a": {"type": "integer", "minimum": 0, "exclusiveMinimum": false,
                    "exclusiveMaximum": false, "default": 0},
                "b": {"type": "boolean", "nullable": false, "default": false, "example": null},
                "c": {"type": "array", "uniqueItems": false,
                    "items": {"type": "string", "minLength": 0, "format": ""}},
                "d": {"type": "object", "properties": {}, "default": {},
                    "x-kubernetes-embedded-resource": false,
                    "anyOf": [{"required": ["x"]}, {"nullable": false, "enum": []}]},
                "e": {"x-kubernetes-int-or-string": true, "nullable": true},
                "nullable": {"type": "object", "additionalProperties": {"type": "string",
                    "nullable": false}},
                "f": {"type": "string", "not": {}, "x-kubernetes-validations": [
                    {"rule": "self == ''", "message": "", "optionalOldSelf": false}]},
            },
        });
        assert_eq!(
            published(&schema, Flavor::V3),
            json!({
                "type": "object",
                "properties": {
                    "a": {"type": "integer", "minimum": 0, "default": 0},
                    "b": {"type": "boolean", "default": false},
                    "c": {"type": "array", "items": {"type": "string", "minLength": 0}},
                    "d": {"type": "object", "default": {}, "anyOf": [{"required": ["x"]}, {}]},
                    "e": {"x-kubernetes-int-or-string": true, "nullable": true,
                        "anyOf": [{"type": "integer"}, {"type": "string"}]},
                    "nullable": {"type": "object", "additionalProperties": {"type": "string"}},
                    "f": {"type": "string", "not": {}, "x-kubernetes-validations": [
                        {"rule": "self == ''", "optionalOldSelf": false}]},
                },
            })
        );
        let v2 = published(&schema, Flavor::V2);
        assert_eq!(
            v2["properties"]["a"],
            json!({"type": "integer", "minimum": 0, "default": 0})
        );
        assert_eq!(
            v2["properties"]["d"],
            json!({"type": "object", "default": {}})
        );
        assert!(v2.get("required").is_none());
    }

    #[test]
    fn schemas_are_reduced_to_what_v2_can_say() {
        let schema = json!({
            "type": "object",
            "required": ["a", "n"],
            "properties": {
                "a": {"type": "string", "anyOf": [{"pattern": "x"}], "not": {"pattern": "y"}},
                "n": {"type": "object", "nullable": true, "properties": {"x": {"type": "string"}}},
                "p": {"type": "object", "x-kubernetes-preserve-unknown-fields": true,
                    "properties": {"x": {"type": "string"}}},
                "k": {"type": "object", "x-kubernetes-preserve-unknown-fields": true,
                    "required": ["x"],
                    "properties": {"x": {"type": "string", "nullable": true}}},
                "l": {"type": "array", "items": {"type": "string", "nullable": true}},
                "q": {"x-kubernetes-int-or-string": true},
                "e": {"type": "object", "x-kubernetes-embedded-resource": true,
                    "x-kubernetes-preserve-unknown-fields": true},
                "f": {"type": "object", "x-kubernetes-embedded-resource": true,
                    "properties": {"spec": {"type": "object"}}},
            },
        });
        assert_eq!(
            convert(&schema, Flavor::V2),
            json!({
                "type": "object",
                "required": ["a"],
                "properties": {
                    "a": {"type": "string"},
                    "n": {},
                    "p": {"x-kubernetes-preserve-unknown-fields": true},
                    "k": {"x-kubernetes-preserve-unknown-fields": true, "required": ["x"]},
                    "l": {"type": "array", "items": {}},
                    "q": {"x-kubernetes-int-or-string": true},
                    "e": {"x-kubernetes-embedded-resource": true,
                        "x-kubernetes-preserve-unknown-fields": true},
                    "f": {"type": "object", "x-kubernetes-embedded-resource": true,
                        "required": ["kind", "apiVersion"],
                        "properties": {
                            "spec": {"type": "object"},
                            "apiVersion": {"description": EMBEDDED_API_VERSION, "type": "string"},
                            "kind": {"description": EMBEDDED_KIND, "type": "string"},
                            "metadata": {"description": OBJECT_METADATA, "$ref":
                                "#/definitions/io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta"},
                        }},
                },
            })
        );
        let v3 = convert(&schema, Flavor::V3);
        assert_eq!(v3["required"], json!(["a", "n"]));
        assert_eq!(v3["properties"]["a"], schema["properties"]["a"]);
        assert_eq!(v3["properties"]["n"], schema["properties"]["n"]);
        assert_eq!(
            v3["properties"]["q"],
            json!({"x-kubernetes-int-or-string": true,
                "anyOf": [{"type": "integer"}, {"type": "string"}]})
        );
        assert_eq!(
            v3["properties"]["e"]["properties"]["metadata"]["allOf"][0]["$ref"],
            "#/components/schemas/io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta"
        );
    }
}
