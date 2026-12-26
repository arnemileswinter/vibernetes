//! The published OpenAPI documents. They are embedded gzipped, with their hashes, by the
//! build script; what custom resources and extension API servers add, and the protobuf
//! form of version 2, are made when asked for.

mod gnostic;
mod made;

use http::header::{CACHE_CONTROL, EXPIRES};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, SystemTime};

use http::{HeaderMap, HeaderValue, Response};
use serde::de::IgnoredAny;
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};
use v8s_api::status::Status;

use self::made::Made;
use crate::aggregator::{self, Aggregator};
use crate::crd::{CustomResources, Flavor, OpenApiParts, Published, document_v3};
use crate::document::{Document, GzipWriter, http_date};
use crate::handlers::negotiate;
use crate::query;
use crate::serve::Body;

include!(concat!(env!("OUT_DIR"), "/openapi.rs"));

const JSON: &str = "application/json";
/// The version 2 document in protobuf, by the names clients ask for it. Answers are
/// labelled with the second: the first is no valid media type.
const PROTOBUF_AS_ASKED: &str = "application/com.github.proto-openapi.spec.v2@v1.0+protobuf";
const PROTOBUF: &str = "application/com.github.proto-openapi.spec.v2.v1.0+protobuf";

/// The compressed documents of custom resources may take this much memory; beyond it
/// they are built again when asked for.
const CUSTOM_CACHE_BYTES: usize = 32 << 20;
/// How long a client waits for a version 2 document of the latest state, in either form,
/// before it is given the last one.
const PATIENCE: Duration = Duration::from_secs(5);
/// A built-in document that names every schema custom resources refer to.
const SHARED_SCHEMAS_FROM: &str = "apis/apps/v1";

pub struct OpenApi {
    root: Document,
    custom: Option<Arc<CustomResources>>,
    cache: Mutex<CustomCache>,
    /// The version 2 document where it is more than the built-in one, and the last one
    /// asked for in protobuf.
    v2: Made,
    v2_protobuf: Made,
    /// Since when the built-in documents are served.
    started: Option<HeaderValue>,
    shared: OnceLock<Map<String, Value>>,
}

/// Documents that depend on the served custom resources, each with the hash of what it
/// was made from.
#[derive(Default)]
struct CustomCache {
    root: Option<(String, Arc<Document>)>,
    v3: HashMap<String, (String, Arc<Document>)>,
}

impl CustomCache {
    fn size(&self) -> usize {
        self.root.iter().map(|(_, d)| d.size()).sum::<usize>()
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
    let document = Document::compressed(&serde_json::to_vec(value).unwrap_or_default());
    Arc::new(document.dated(http_date(SystemTime::now())))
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
        let started = http_date(SystemTime::now());
        Self {
            root: Document::new(root),
            custom: None,
            cache: Mutex::default(),
            v2: Made::new(PATIENCE),
            v2_protobuf: Made::new(PATIENCE),
            started,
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

    /// The version 2 document of everything served: the built-in one with the paths and
    /// definitions of custom resources and of extension API servers.
    async fn v2(
        &self,
        published: Option<&Published>,
        aggregator: Option<&Aggregator>,
    ) -> Result<Arc<Document>, Status> {
        let built_in = || Document::from_gzip(V2.1, V2.0);
        let remote = match aggregator {
            Some(aggregator) => aggregator.openapi_v2().await,
            None => aggregator::RemoteOpenApi::default(),
        };
        if published.is_none() && remote.is_empty() {
            return Ok(Arc::new(built_in().dated(self.started.clone())));
        }
        let state = published.map_or("", |published| published.hash.as_str());
        let state = format!("{state} {}", remote.state());
        let custom = published.and(self.custom.clone());
        let make = move || {
            let parts = match custom {
                Some(custom) => custom.openapi(None, Flavor::V2)?,
                None => OpenApiParts::default(),
            };
            let sections = remote.merged_into(parts.paths, parts.schemas);
            let mut compressed = GzipWriter::new();
            with_members(&built_in().plain(), sections, &mut compressed)
                .map_err(Status::internal_error)?;
            let document = compressed.finish().map_err(Status::internal_error)?;
            Ok(document.dated(http_date(SystemTime::now())))
        };
        self.v2.get(&state, make).await
    }

    /// The version 2 document `json` in protobuf.
    async fn v2_protobuf(&self, json: Arc<Document>) -> Result<Arc<Document>, Status> {
        let state = String::from_utf8_lossy(json.etag().as_bytes()).into_owned();
        let make = move || {
            json.converted(gnostic::write)
                .map_err(Status::internal_error)
        };
        self.v2_protobuf.get(&state, make).await
    }

    /// The index of version 3, with the group versions of extension API servers.
    async fn respond_index(
        &self,
        published: Option<&Published>,
        request: &HeaderMap,
        aggregator: Option<&Aggregator>,
    ) -> Response<Body> {
        let root = published.map(|published| self.custom_root(published));
        let root = root.as_deref().unwrap_or(&self.root);
        let Some(aggregator) = aggregator else {
            return root.respond(request, JSON);
        };
        let mut index = serde_json::from_slice(&root.plain()).unwrap_or_default();
        aggregator.openapi_v3_index(&mut index).await;
        to_document(&index).respond(request, JSON)
    }

    /// The version 2 document of everything served, in the form the client prefers.
    async fn respond_v2(
        &self,
        published: Option<&Published>,
        request: &HeaderMap,
        aggregator: Option<&Aggregator>,
    ) -> Result<Response<Body>, Status> {
        let form = negotiate::form(request, &[JSON, PROTOBUF_AS_ASKED, PROTOBUF])?;
        let document = self.v2(published, aggregator).await?;
        if form == JSON {
            return Ok(document.respond(request, JSON));
        }
        if document.known(request) {
            return Ok(document.respond(request, PROTOBUF));
        }
        let document = self.v2_protobuf(document).await?;
        Ok(document.respond(request, PROTOBUF))
    }

    /// The document of one group version. A URL that names its hash never changes its
    /// content.
    fn respond_v3(
        &self,
        published: Option<&Published>,
        name: &str,
        query: Option<&str>,
        request: &HeaderMap,
    ) -> Option<Result<Response<Body>, Status>> {
        let document = match built_in(name) {
            Some((_, hash, member)) => {
                Arc::new(Document::from_gzip(member, hash).dated(self.started.clone()))
            }
            None => match self.custom_v3(published?, name)? {
                Ok(document) => document,
                Err(status) => return Some(Err(status)),
            },
        };
        if let Err(status) = negotiate::form(request, &[JSON]) {
            return Some(Err(status));
        }
        let mut response = document.respond(request, JSON);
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

    /// The answer to a GET below `/openapi/`, or `None` if `path` names no document. The
    /// available extension API servers of `aggregator` are described as well.
    ///
    /// # Errors
    /// 406 when the client accepts only a form that is not published.
    pub async fn respond(
        &self,
        path: &str,
        query: Option<&str>,
        request: &HeaderMap,
        aggregator: Option<&Aggregator>,
    ) -> Option<Result<Response<Body>, Status>> {
        let path = path.trim_end_matches('/').strip_prefix("/openapi/")?;
        let published = self
            .custom
            .as_ref()
            .map(|custom| custom.published())
            .filter(|published| !published.groups.is_empty());
        let published = published.as_deref();
        let aggregator = aggregator.filter(|aggregator| aggregator.serves_remote());
        match path {
            "v2" => Some(self.respond_v2(published, request, aggregator).await),
            "v3" => Some(Ok(self.respond_index(published, request, aggregator).await)),
            _ => self.respond_v3(published, path.strip_prefix("v3/")?, query, request),
        }
    }
}

#[cfg(test)]
mod tests {
    use http::StatusCode;
    use http::header::{ACCEPT, CONTENT_TYPE, ETAG, IF_NONE_MATCH, LAST_MODIFIED, VARY};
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
                .respond("/openapi/v3", None, &request, None)
                .await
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
            .respond(path, Some(query), &request, None)
            .await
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
                .respond("/openapi/v3/apis/nope/v1", None, &request, None)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn v2_is_derived_from_the_v3_documents() {
        let openapi = OpenApi::new();
        let request = HeaderMap::new();
        let v2 = json_of(
            openapi
                .respond("/openapi/v2", None, &request, None)
                .await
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
    async fn enumerations_are_published_and_defaults_in_version_3_alone() {
        let openapi = OpenApi::new();
        let headers = HeaderMap::new();
        let v3 = json_of(
            openapi
                .respond("/openapi/v3/api/v1", None, &headers, None)
                .await
                .unwrap()
                .unwrap(),
        )
        .await;
        let v2 = json_of(
            openapi
                .respond("/openapi/v2", None, &headers, None)
                .await
                .unwrap()
                .unwrap(),
        )
        .await;
        let protocol = "/io.k8s.api.core.v1.ServicePort/properties/protocol/default";
        assert_eq!(
            v3["components"]["schemas"].pointer(protocol).unwrap(),
            "TCP"
        );
        assert!(v2["definitions"].pointer(protocol).is_none());
        let property = "io.k8s.apiextensions-apiserver.pkg.apis.apiextensions.v1.JSONSchemaProps";
        assert!(v2["definitions"][property]["properties"]["default"].is_object());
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

    #[tokio::test]
    async fn version_2_is_answered_in_the_form_asked_for() {
        let openapi = OpenApi::new();
        let mut request = HeaderMap::new();
        let json = openapi.respond("/openapi/v2", None, &request, None).await;
        let json = json.unwrap().unwrap();
        for (accept, answered) in [
            (PROTOBUF_AS_ASKED, PROTOBUF),
            (PROTOBUF, PROTOBUF),
            ("*/*", JSON),
        ] {
            request.insert(ACCEPT, HeaderValue::from_static(accept));
            let answer = openapi.respond("/openapi/v2", None, &request, None).await;
            let answer = answer.unwrap().unwrap();
            assert_eq!(answer.status(), StatusCode::OK);
            assert_eq!(answer.headers()[CONTENT_TYPE], answered, "{accept}");
            for same in [ETAG, LAST_MODIFIED, VARY] {
                assert_eq!(answer.headers()[&same], json.headers()[&same]);
            }
        }
        request.insert(ACCEPT, HeaderValue::from_static("application/yaml"));
        let refused = openapi.respond("/openapi/v2", None, &request, None).await;
        assert_eq!(refused.unwrap().unwrap_err().code, 406);

        // Who has it causes no work.
        let openapi = OpenApi::new();
        request.insert(ACCEPT, HeaderValue::from_static(PROTOBUF_AS_ASKED));
        request.insert(IF_NONE_MATCH, json.headers()[ETAG].clone());
        let known = openapi.respond("/openapi/v2", None, &request, None).await;
        assert_eq!(known.unwrap().unwrap().status(), StatusCode::NOT_MODIFIED);
        assert!(openapi.v2_protobuf.is_empty());
    }
}
