//! The published OpenAPI documents. They are embedded gzipped, with their hashes, by the
//! build script; nothing is decoded or compressed at run time.

use http::header::{ACCEPT, CACHE_CONTROL, EXPIRES};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Response};
use serde::de::IgnoredAny;
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};
use v8s_api::status::Status;

use crate::aggregator::Aggregator;
use crate::crd::{CustomResources, Flavor, Published, document_v3};
use crate::document::{Document, GzipWriter};
use crate::query;
use crate::serve::Body;

include!(concat!(env!("OUT_DIR"), "/openapi.rs"));

const JSON: &str = "application/json";

/// The compressed documents of custom resources may take this much memory; beyond it
/// they are built again when asked for.
const CUSTOM_CACHE_BYTES: usize = 32 << 20;
/// A built-in document that names every schema custom resources refer to.
const SHARED_SCHEMAS_FROM: &str = "apis/apps/v1";

pub struct OpenApi {
    root: Document,
    custom: Option<Arc<CustomResources>>,
    cache: Mutex<CustomCache>,
    /// The last version 2 document with those of extension API servers merged in,
    /// next to the bytes it was made from.
    merged_v2: Mutex<Option<(Bytes, Arc<Document>)>>,
    shared: OnceLock<Map<String, Value>>,
}

/// Documents that depend on the served custom resources, each with the hash of what it
/// was made from.
#[derive(Default)]
struct CustomCache {
    root: Option<(String, Arc<Document>)>,
    v2: Option<(String, Arc<Document>)>,
    v3: HashMap<String, (String, Arc<Document>)>,
}

impl CustomCache {
    fn size(&self) -> usize {
        let single = |entry: &Option<(String, Arc<Document>)>| {
            entry.as_ref().map_or(0, |(_, document)| document.size())
        };
        single(&self.root)
            + single(&self.v2)
            + self.v3.values().map(|(_, d)| d.size()).sum::<usize>()
    }

    /// Drops group version documents until the cache fits; `keep` goes last.
    fn fit(&mut self, keep: &str) {
        while self.size() > CUSTOM_CACHE_BYTES {
            let Some(evicted) = self.v3.keys().find(|key| *key != keep).cloned() else {
                break;
            };
            self.v3.remove(&evicted);
        }
    }
}

fn to_document(value: &Value) -> Arc<Document> {
    Arc::new(Document::compressed(
        &serde_json::to_vec(value).unwrap_or_default(),
    ))
}

/// The document `base` with the entries of each of `sections` added to its member of
/// that name; what `base` already has stays. The text of `base` is copied, never built
/// into a tree: the version 2 document of the built-in resources is megabytes of JSON,
/// and this runs whenever the set of custom resources or extension API servers changed.
pub(crate) fn with_members<W: io::Write>(
    base: &[u8],
    sections: Vec<(&str, Map<String, Value>)>,
    out: &mut W,
) -> Result<(), serde_json::Error> {
    fn put<W: io::Write>(out: &mut W, text: &[u8]) -> Result<(), serde_json::Error> {
        out.write_all(text)
            .map_err(<serde_json::Error as serde::ser::Error>::custom)
    }
    let members: BTreeMap<String, &RawValue> = serde_json::from_slice(base)?;
    let mut added = sections;
    put(out, b"{")?;
    let mut any = false;
    for (key, raw) in &members {
        if any {
            put(out, b",")?;
        }
        any = true;
        serde_json::to_writer(&mut *out, key)?;
        put(out, b":")?;
        let text = raw.get().trim_end();
        let extra = added
            .iter_mut()
            .find(|(name, _)| *name == key.as_str())
            .map(|(_, extra)| std::mem::take(extra));
        let (Some(extra), Some(open)) = (extra, text.strip_suffix('}')) else {
            put(out, text.as_bytes())?;
            continue;
        };
        let existing: HashMap<String, IgnoredAny> = serde_json::from_str(text)?;
        put(out, open.as_bytes())?;
        let mut first = existing.is_empty();
        for (name, value) in extra {
            if existing.contains_key(&name) {
                continue;
            }
            if !first {
                put(out, b",")?;
            }
            first = false;
            serde_json::to_writer(&mut *out, &name)?;
            put(out, b":")?;
            serde_json::to_writer(&mut *out, &value)?;
        }
        put(out, b"}")?;
    }
    for (name, extra) in added {
        if extra.is_empty() || members.contains_key(name) {
            continue;
        }
        if any {
            put(out, b",")?;
        }
        any = true;
        serde_json::to_writer(&mut *out, name)?;
        put(out, b":")?;
        serde_json::to_writer(&mut *out, &extra)?;
    }
    put(out, b"}")
}

fn built_in(path: &str) -> Option<&'static (&'static str, &'static str, &'static [u8])> {
    V3.iter().find(|(name, _, _)| *name == path)
}

/// Whether the request accepts JSON: no preference, a wildcard, or JSON named.
fn accepts_json(request: &HeaderMap) -> bool {
    let mut clauses = request
        .get_all(ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|clause| clause.split(';').next().unwrap_or_default().trim())
        .peekable();
    clauses.peek().is_none()
        || clauses.any(|media_type| matches!(media_type, JSON | "*/*" | "application/*"))
}

impl Default for OpenApi {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenApi {
    #[must_use]
    pub fn new() -> Self {
        let paths: Map<_, _> = V3
            .iter()
            .map(|(path, hash, _)| {
                let url = format!("/openapi/v3/{path}?hash={hash}");
                ((*path).to_owned(), json!({"serverRelativeURL": url}))
            })
            .collect();
        let root = serde_json::to_vec(&json!({"paths": paths})).unwrap_or_default();
        Self {
            root: Document::new(root),
            custom: None,
            cache: Mutex::default(),
            merged_v2: Mutex::default(),
            shared: OnceLock::new(),
        }
    }

    /// Publishes what `custom` serves next to the built-in resources.
    #[must_use]
    pub fn with_custom(mut self, custom: Arc<CustomResources>) -> Self {
        self.custom = Some(custom);
        self
    }

    /// The schemas of the kinds every resource shares: metadata, options, `Status`,
    /// `Scale`.
    fn shared(&self) -> &Map<String, Value> {
        self.shared.get_or_init(|| {
            #[derive(serde::Deserialize)]
            struct Described<'a> {
                #[serde(borrow)]
                components: Components<'a>,
            }
            #[derive(serde::Deserialize)]
            struct Components<'a> {
                #[serde(borrow)]
                schemas: BTreeMap<String, &'a RawValue>,
            }
            // Only the schemas that are kept become values; the rest of the document
            // stays text.
            let json = built_in(SHARED_SCHEMAS_FROM)
                .map(|(_, hash, member)| Document::from_gzip(member, hash).plain())
                .unwrap_or_default();
            let Ok(document) = serde_json::from_slice::<Described<'_>>(&json) else {
                return Map::new();
            };
            document
                .components
                .schemas
                .into_iter()
                .filter(|(name, _)| {
                    name.starts_with("io.k8s.apimachinery.") || name.contains(".autoscaling.v1.")
                })
                .filter_map(|(name, schema)| {
                    let schema = serde_json::from_str(schema.get()).ok()?;
                    Some((name, schema))
                })
                .collect()
        })
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, CustomCache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The index of the group versions, with those of custom resources.
    fn custom_root(&self, published: &Published) -> Arc<Document> {
        if let Some((hash, document)) = &self.cache().root
            && *hash == published.hash
        {
            return Arc::clone(document);
        }
        let mut paths: Map<_, _> = V3
            .iter()
            .map(|(path, hash, _)| {
                let url = format!("/openapi/v3/{path}?hash={hash}");
                ((*path).to_owned(), json!({"serverRelativeURL": url}))
            })
            .collect();
        for group in &published.groups {
            for version in &group.versions {
                let path = format!("apis/{}/{}", group.name, version.version);
                if built_in(&path).is_none() {
                    let url = format!("/openapi/v3/{path}?hash={}", version.hash);
                    paths.insert(path, json!({"serverRelativeURL": url}));
                }
            }
        }
        let document = Arc::new(Document::new(
            serde_json::to_vec(&json!({"paths": paths})).unwrap_or_default(),
        ));
        let mut cache = self.cache();
        cache.v3.retain(|name, _| {
            published.groups.iter().any(|group| {
                let served = |v: &crate::crd::PublishedVersion| {
                    name.strip_prefix("apis/").and_then(|n| n.split_once('/'))
                        == Some((group.name.as_str(), v.version.as_str()))
                };
                group.versions.iter().any(served)
            })
        });
        cache.root = Some((published.hash.clone(), Arc::clone(&document)));
        drop(cache);
        document
    }

    /// The document of a group version that only custom resources serve.
    fn custom_v3(
        &self,
        published: &Published,
        name: &str,
    ) -> Option<Result<Arc<Document>, Status>> {
        let custom = self.custom.as_ref()?;
        let (group, version) = name.strip_prefix("apis/")?.split_once('/')?;
        let served = published
            .group(group)?
            .versions
            .iter()
            .find(|v| v.version == version)?;
        if let Some((hash, document)) = self.cache().v3.get(name)
            && *hash == served.hash
        {
            return Some(Ok(Arc::clone(document)));
        }
        let parts = match custom.openapi(Some((group, version)), Flavor::V3) {
            Ok(parts) => parts,
            Err(status) => return Some(Err(status)),
        };
        let document = to_document(&document_v3(parts, self.shared()));
        let mut cache = self.cache();
        cache.v3.insert(
            name.to_owned(),
            (served.hash.clone(), Arc::clone(&document)),
        );
        cache.fit(name);
        Some(Ok(document))
    }

    /// The v2 document with the paths and definitions of custom resources.
    fn custom_v2(&self, published: &Published) -> Result<Arc<Document>, Status> {
        if let Some((hash, document)) = &self.cache().v2
            && *hash == published.hash
        {
            return Ok(Arc::clone(document));
        }
        let Some(custom) = &self.custom else {
            return Err(Status::internal_error("no custom resources"));
        };
        let parts = custom.openapi(None, Flavor::V2)?;
        let built_in = Document::from_gzip(V2.1, V2.0).plain();
        let sections = vec![("paths", parts.paths), ("definitions", parts.schemas)];
        let mut compressed = GzipWriter::new();
        with_members(&built_in, sections, &mut compressed).map_err(Status::internal_error)?;
        drop(built_in);
        let document = Arc::new(compressed.finish().map_err(Status::internal_error)?);
        let mut cache = self.cache();
        cache.v2 = Some((published.hash.clone(), Arc::clone(&document)));
        cache.fit("");
        Ok(document)
    }

    /// The answer to a GET of a document that extension API servers add to: version 2
    /// and the index of version 3. `None` for every other path, and while no extension
    /// API server is available.
    ///
    /// # Errors
    /// 406 when the client accepts only a form that is not published.
    pub async fn respond_merged(
        &self,
        path: &str,
        request: &HeaderMap,
        aggregator: &Aggregator,
    ) -> Option<Result<Response<Body>, Status>> {
        let path = path.trim_end_matches('/');
        if !matches!(path, "/openapi/v2" | "/openapi/v3") || !aggregator.serves_remote() {
            return None;
        }
        let published = self
            .custom
            .as_ref()
            .map(|custom| custom.published())
            .filter(|published| !published.groups.is_empty());
        if path == "/openapi/v3" {
            let root = published.as_ref().map(|p| self.custom_root(p));
            let root = root.as_deref().unwrap_or(&self.root);
            let mut index = serde_json::from_slice(&root.plain()).unwrap_or_default();
            aggregator.openapi_v3_index(&mut index).await;
            return Some(Ok(to_document(&index).respond(request, JSON)));
        }
        if !accepts_json(request) {
            return Some(Err(Status::not_acceptable(&[JSON])));
        }
        let local = match &published {
            Some(published) => match self.custom_v2(published) {
                Ok(document) => document,
                Err(status) => return Some(Err(status)),
            },
            None => Arc::new(Document::from_gzip(V2.1, V2.0)),
        };
        let etag = String::from_utf8_lossy(local.etag().as_bytes()).into_owned();
        let merged = match aggregator.openapi_v2(&etag, || local.plain()).await {
            Ok(Some(merged)) => merged,
            Ok(None) => return Some(Ok(local.respond(request, JSON))),
            Err(status) => return Some(Err(status)),
        };
        let mut kept = self
            .merged_v2
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let document = match kept.as_ref() {
            // The aggregator hands out the same bytes until it merges again.
            Some((from, document)) if from.as_ptr() == merged.as_ptr() => Arc::clone(document),
            _ => {
                let document = Arc::new(Document::compressed(&merged));
                *kept = Some((merged, Arc::clone(&document)));
                document
            }
        };
        drop(kept);
        Some(Ok(document.respond(request, JSON)))
    }

    /// The answer to a GET below `/openapi/`, or `None` if `path` names no document.
    ///
    /// # Errors
    /// 406 when the client accepts only a form that is not published.
    pub fn respond(
        &self,
        path: &str,
        query: Option<&str>,
        request: &HeaderMap,
    ) -> Option<Result<Response<Body>, Status>> {
        let published = self
            .custom
            .as_ref()
            .map(|custom| custom.published())
            .filter(|published| !published.groups.is_empty());
        let document = match path.trim_end_matches('/') {
            "/openapi/v2" => match &published {
                Some(published) => match self.custom_v2(published) {
                    Ok(document) => document,
                    Err(status) => return Some(Err(status)),
                },
                None => Arc::new(Document::from_gzip(V2.1, V2.0)),
            },
            "/openapi/v3" => {
                let root = published.as_ref().map(|p| self.custom_root(p));
                let root = root.as_deref().unwrap_or(&self.root);
                return Some(Ok(root.respond(request, JSON)));
            }
            other => {
                let name = other.strip_prefix("/openapi/v3/")?;
                match built_in(name) {
                    Some((_, hash, member)) => Arc::new(Document::from_gzip(member, hash)),
                    None => match self.custom_v3(published.as_deref()?, name)? {
                        Ok(document) => document,
                        Err(status) => return Some(Err(status)),
                    },
                }
            }
        };
        if !accepts_json(request) {
            return Some(Err(Status::not_acceptable(&[JSON])));
        }
        let mut response = document.respond(request, JSON);
        // A URL that names the content's hash never changes its content.
        if query.is_some_and(|q| query::values(q, "hash").next().is_some()) {
            let headers = response.headers_mut();
            headers.insert(
                CACHE_CONTROL,
                HeaderValue::from_static("public, immutable, max-age=31536000"),
            );
            headers.insert(
                EXPIRES,
                HeaderValue::from_static("Fri, 31 Dec 9999 23:59:59 GMT"),
            );
        }
        Some(Ok(response))
    }
}

#[cfg(test)]
mod tests {
    use http::StatusCode;
    use http_body_util::BodyExt;
    use serde_json::Value;

    use super::*;

    async fn json_of(response: Response<Body>) -> Value {
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn v3_index_points_at_every_served_group_version() {
        let openapi = OpenApi::new();
        let request = HeaderMap::new();
        let root = json_of(
            openapi
                .respond("/openapi/v3", None, &request)
                .unwrap()
                .unwrap(),
        )
        .await;
        let paths = root["paths"].as_object().unwrap();
        assert!(paths.contains_key("api/v1") && paths.contains_key("apis/apps/v1"));
        assert!(!paths.contains_key("apis/certificates.k8s.io/v1beta1"));

        let url = paths["apis/batch/v1"]["serverRelativeURL"]
            .as_str()
            .unwrap();
        let (path, query) = url.split_once('?').unwrap();
        let response = openapi
            .respond(path, Some(query), &request)
            .unwrap()
            .unwrap();
        assert!(
            response.headers()[CACHE_CONTROL]
                .to_str()
                .unwrap()
                .contains("immutable")
        );
        let document = json_of(response).await;
        assert!(document["components"]["schemas"]["io.k8s.api.batch.v1.Job"].is_object());
        assert!(
            openapi
                .respond("/openapi/v3/apis/nope/v1", None, &request)
                .is_none()
        );
    }

    #[tokio::test]
    async fn v2_is_derived_from_the_v3_documents() {
        let openapi = OpenApi::new();
        let request = HeaderMap::new();
        let v2 = json_of(
            openapi
                .respond("/openapi/v2", None, &request)
                .unwrap()
                .unwrap(),
        )
        .await;
        assert_eq!(v2["swagger"], "2.0");
        for section in ["paths", "definitions"] {
            let mut names = v2[section].as_object().unwrap().keys();
            let found = names.find(|name| name.to_lowercase().contains("componentstatus"));
            assert_eq!(found, None);
        }
        let pod = &v2["definitions"]["io.k8s.api.core.v1.Pod"];
        assert_eq!(
            pod["properties"]["spec"]["$ref"],
            "#/definitions/io.k8s.api.core.v1.PodSpec"
        );
        let quantity = &v2["definitions"]["io.k8s.apimachinery.pkg.api.resource.Quantity"];
        assert_eq!(quantity["type"], "string");
        let create = &v2["paths"]["/api/v1/namespaces/{namespace}/configmaps"]["post"];
        assert_eq!(create["parameters"][0]["in"], "body");
        assert_eq!(
            create["parameters"][0]["schema"]["$ref"],
            "#/definitions/io.k8s.api.core.v1.ConfigMap"
        );
        assert_eq!(create["parameters"][1]["type"], "string");
        assert_eq!(
            create["responses"]["200"]["schema"]["$ref"],
            "#/definitions/io.k8s.api.core.v1.ConfigMap"
        );
        assert!(
            !serde_json::to_string(&v2)
                .unwrap()
                .contains("#/components/schemas/")
        );
    }

    #[tokio::test]
    async fn enumerations_are_published() {
        let openapi = OpenApi::new();
        let headers = HeaderMap::new();
        let v3 = json_of(
            openapi
                .respond("/openapi/v3/api/v1", None, &headers)
                .unwrap()
                .unwrap(),
        )
        .await;
        let v2 = json_of(
            openapi
                .respond("/openapi/v2", None, &headers)
                .unwrap()
                .unwrap(),
        )
        .await;
        for schemas in [&v3["components"]["schemas"], &v2["definitions"]] {
            let properties =
                |name: &str| &schemas[format!("io.k8s.api.core.v1.{name}")]["properties"];
            let policy = &properties("Container")["imagePullPolicy"];
            assert_eq!(policy["enum"], json!(["Always", "IfNotPresent", "Never"]));
            let description = policy["description"].as_str().unwrap();
            assert!(description.starts_with("imagePullPolicy is the image pull policy."));
            assert!(description.contains("\n\nPossible enum values:\n - `\"Always\"` means"));
            assert_eq!(
                properties("PersistentVolumeClaimSpec")["accessModes"]["items"]["enum"],
                json!([
                    "ReadOnlyMany",
                    "ReadWriteMany",
                    "ReadWriteOnce",
                    "ReadWriteOncePod"
                ])
            );
        }
    }

    fn members(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(members) => members,
            _ => panic!("not an object"),
        }
    }

    #[test]
    fn members_are_added_to_the_text_of_a_document() {
        let base = br#"{"swagger":"2.0","paths":{"/a":{"get":{}}},"definitions":{}, "info":{"title":"}"}}"#;
        let paths = members(json!({"/a": {"put": {}}, "/b": {"get": {"x": [1, "}"]}}}));
        let definitions = members(json!({"T": {"type": "object"}}));
        let sections = vec![
            ("paths", paths),
            ("definitions", definitions),
            ("parameters", members(json!({"p": {"in": "query"}}))),
            ("responses", Map::new()),
        ];
        let mut merged = Vec::new();
        with_members(base, sections, &mut merged).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&merged).unwrap(),
            json!({
                "swagger": "2.0",
                "paths": {"/a": {"get": {}}, "/b": {"get": {"x": [1, "}"]}}},
                "definitions": {"T": {"type": "object"}},
                "info": {"title": "}"},
                "parameters": {"p": {"in": "query"}},
            })
        );
        assert!(with_members(b"[1]", Vec::new(), &mut Vec::new()).is_err());
    }

    #[test]
    fn the_built_in_document_keeps_everything_when_members_are_added() {
        let built_in = Document::from_gzip(V2.1, V2.0).plain();
        let paths = members(json!({"/apis/example.com/v1/widgets": {"get": {}}}));
        let definitions = members(json!({"com.example.v1.Widget": {"type": "object"}}));
        let sections = vec![
            ("paths", paths.clone()),
            ("definitions", definitions.clone()),
        ];
        let mut merged = Vec::new();
        with_members(&built_in, sections, &mut merged).unwrap();
        // Within a few bytes of what was added: nothing is rewritten.
        assert!(merged.len() < built_in.len() + 200);

        let mut expected: Value = serde_json::from_slice(&built_in).unwrap();
        for (key, added) in [("paths", paths), ("definitions", definitions)] {
            expected[key].as_object_mut().unwrap().extend(added);
        }
        assert_eq!(serde_json::from_slice::<Value>(&merged).unwrap(), expected);
    }

    #[test]
    fn protobuf_only_clients_are_told_what_is_published() {
        let openapi = OpenApi::new();
        let mut request = HeaderMap::new();
        let protobuf = "application/com.github.proto-openapi.spec.v2@v1.0+protobuf";
        request.insert(ACCEPT, HeaderValue::from_static(protobuf));
        let refused = openapi
            .respond("/openapi/v2", None, &request)
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.code, 406);
    }
}
