//! Discovery documents, computed once from the schema tables: the legacy per-path
//! documents and the aggregated form.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use http::{HeaderMap, Response};
use serde_json::{Value, json};
use v8s_api::ident::api_version;
use v8s_api::schema::{Group, GroupVersion, Resource, Tables};

use crate::aggregator::Aggregator;
use crate::crd::{CustomResources, Published};
use crate::document::Document;
use crate::resource_metrics::{GROUP, ResourceMetrics, VERSION};
use crate::serve::Body;

const JSON: &str = "application/json";
const AGGREGATED: &str = "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList";

/// What a merged document was made from: the aggregator's generation and the tag of
/// this server's own document.
type Stamp = (u64, http::HeaderValue);

pub struct Discovery {
    /// Legacy documents by path: `/api`, `/apis`, `/apis/<group>`, `/api/v1`,
    /// `/apis/<group>/<version>`.
    legacy: HashMap<String, Document>,
    aggregated_core: Document,
    aggregated_groups: Document,
    /// Documents with the groups of extension API servers merged in, by the generation
    /// of the aggregator they were made at.
    merged: Mutex<HashMap<&'static str, (Stamp, Arc<Document>)>>,
    /// The `APIGroup` and `APIGroupDiscovery` objects of the built-in groups, to list
    /// next to those of custom resources.
    group_list: Vec<Value>,
    aggregated_group_list: Vec<Value>,
    custom: Option<Arc<CustomResources>>,
    custom_documents: Mutex<Option<Arc<CustomDocuments>>>,
}

/// The documents that differ from the built-in ones while custom resources are served.
struct CustomDocuments {
    /// [`Published::hash`] of what these were made from.
    hash: String,
    legacy: HashMap<String, Document>,
    aggregated_groups: Document,
}

/// Whether a version is served: stable versions only, as upstream does by default.
#[must_use]
pub fn served(version: &str) -> bool {
    version
        .strip_prefix('v')
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn versions(group: Group<'_>) -> impl Iterator<Item = GroupVersion<'_>> {
    group.versions().filter(|v| served(v.version()))
}

fn group_version(version: GroupVersion<'_>) -> Value {
    json!({
        "groupVersion": api_version(version.group(), version.version()),
        "version": version.version(),
    })
}

fn group_document(group: Group<'_>) -> Value {
    json!({
        "name": group.name(),
        "versions": versions(group).map(group_version).collect::<Vec<_>>(),
        "preferredVersion": group_version(group.preferred_version()),
    })
}

fn strings<'a>(values: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    values.collect()
}

fn legacy_resource(resource: Resource<'_>) -> Value {
    let version = resource.group_version();
    let (kind_group, kind_version, kind) = resource.kind();
    let mut entry = json!({
        "name": resource.name(),
        "singularName": resource.singular(),
        "namespaced": resource.namespaced(),
        "kind": kind,
        "verbs": strings(resource.verbs()),
    });
    if (kind_group, kind_version) != (version.group(), version.version()) {
        entry["group"] = kind_group.into();
        entry["version"] = kind_version.into();
    }
    for (key, values) in [
        ("shortNames", strings(resource.short_names())),
        ("categories", strings(resource.categories())),
    ] {
        if !values.is_empty() {
            entry[key] = values.into();
        }
    }
    if !resource.storage_version_hash().is_empty() {
        entry["storageVersionHash"] = resource.storage_version_hash().into();
    }
    entry
}

/// The kind a resource answers with; group and version are left empty where they are
/// those of the enclosing group version, as upstream writes them.
fn response_kind(resource: Resource<'_>) -> Value {
    let version = resource.group_version();
    let (kind_group, kind_version, kind) = resource.kind();
    if (kind_group, kind_version) == (version.group(), version.version()) {
        json!({"group": "", "version": "", "kind": kind})
    } else {
        json!({"group": kind_group, "version": kind_version, "kind": kind})
    }
}

fn aggregated_resource(resource: Resource<'_>) -> Value {
    let mut entry = json!({
        "resource": resource.name(),
        "responseKind": response_kind(resource),
        "scope": if resource.namespaced() { "Namespaced" } else { "Cluster" },
        "singularResource": resource.singular(),
        "verbs": strings(resource.verbs()),
    });
    for (key, values) in [
        ("shortNames", strings(resource.short_names())),
        ("categories", strings(resource.categories())),
    ] {
        if !values.is_empty() {
            entry[key] = values.into();
        }
    }
    let subresources: Vec<Value> = resource
        .subresources()
        .map(|sub| {
            json!({
                "subresource": sub.name().split_once('/').map_or("", |(_, name)| name),
                "responseKind": response_kind(sub),
                "verbs": strings(sub.verbs()),
            })
        })
        .collect();
    if !subresources.is_empty() {
        entry["subresources"] = subresources.into();
    }
    entry
}

fn aggregated_group(group: Group<'_>) -> Value {
    let mut ordered: Vec<GroupVersion<'_>> = vec![group.preferred_version()];
    ordered.extend(versions(group).filter(|v| v.version() != group.preferred_version().version()));
    let versions: Vec<Value> = ordered
        .into_iter()
        .map(|version| {
            json!({
                "version": version.version(),
                "freshness": "Current",
                "resources": version
                    .resources()
                    .filter(|r| !r.is_subresource())
                    .map(aggregated_resource)
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    let metadata = if group.name().is_empty() {
        json!({})
    } else {
        json!({"name": group.name()})
    };
    json!({"metadata": metadata, "versions": versions})
}

fn aggregated_list(groups: &[Value]) -> Document {
    document(&json!({
        "kind": "APIGroupDiscoveryList",
        "apiVersion": "apidiscovery.k8s.io/v2",
        "metadata": {},
        "items": groups,
    }))
}

fn document(value: &Value) -> Document {
    Document::new(serde_json::to_vec(value).unwrap_or_default())
}

impl Discovery {
    /// `server_address` is what `/api` advertises to clients: `host:port`.
    #[must_use]
    pub fn builtin(server_address: &str) -> Self {
        let tables = Tables::builtin();
        let mut legacy = HashMap::new();
        let mut group_list = Vec::new();
        let mut aggregated_core = Vec::new();
        let mut aggregated_groups = Vec::new();

        for group in tables.groups() {
            if !served(group.preferred_version().version()) {
                continue;
            }
            let core = group.name().is_empty();
            if core {
                aggregated_core.push(aggregated_group(group));
                let versions: Vec<&str> = versions(group).map(GroupVersion::version).collect();
                legacy.insert(
                    "/api".to_owned(),
                    document(&json!({
                        "kind": "APIVersions",
                        "versions": versions,
                        "serverAddressByClientCIDRs": [
                            {"clientCIDR": "0.0.0.0/0", "serverAddress": server_address},
                        ],
                    })),
                );
            } else {
                aggregated_groups.push(aggregated_group(group));
                let mut entry = group_document(group);
                group_list.push(entry.clone());
                entry["kind"] = "APIGroup".into();
                entry["apiVersion"] = "v1".into();
                legacy.insert(format!("/apis/{}", group.name()), document(&entry));
            }
            for version in versions(group) {
                let path = if core {
                    format!("/api/{}", version.version())
                } else {
                    format!("/apis/{}/{}", group.name(), version.version())
                };
                let mut list = json!({
                    "kind": "APIResourceList",
                    "groupVersion": api_version(version.group(), version.version()),
                    "resources": version.resources().map(legacy_resource).collect::<Vec<_>>(),
                });
                // The core group's list has never named its own version.
                if !core {
                    list["apiVersion"] = "v1".into();
                }
                legacy.insert(path, document(&list));
            }
        }
        let (mut group, resources, aggregated) = ResourceMetrics::discovery();
        group_list.push(group.clone());
        aggregated_groups.push(aggregated);
        group["kind"] = "APIGroup".into();
        group["apiVersion"] = "v1".into();
        legacy.insert(format!("/apis/{GROUP}"), document(&group));
        legacy.insert(format!("/apis/{GROUP}/{VERSION}"), document(&resources));
        legacy.insert(
            "/apis".to_owned(),
            document(&json!({"kind": "APIGroupList", "apiVersion": "v1", "groups": group_list})),
        );
        Self {
            legacy,
            aggregated_core: aggregated_list(&aggregated_core),
            aggregated_groups: aggregated_list(&aggregated_groups),
            merged: Mutex::default(),
            group_list,
            aggregated_group_list: aggregated_groups,
            custom: None,
            custom_documents: Mutex::default(),
        }
    }

    /// Lists what `custom` serves next to the built-in resources.
    #[must_use]
    pub fn with_custom(mut self, custom: Arc<CustomResources>) -> Self {
        self.custom = Some(custom);
        self
    }

    fn custom_documents(&self) -> Option<Arc<CustomDocuments>> {
        let published = self.custom.as_ref()?.published();
        if published.groups.is_empty() {
            return None;
        }
        let mut cached = self
            .custom_documents
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(documents) = cached.as_ref().filter(|d| d.hash == published.hash) {
            return Some(Arc::clone(documents));
        }
        let documents = Arc::new(self.build_custom(&published));
        *cached = Some(Arc::clone(&documents));
        Some(documents)
    }

    /// A group that built-in resources serve keeps its built-in documents.
    fn build_custom(&self, published: &Published) -> CustomDocuments {
        let mut legacy = HashMap::new();
        let mut group_list = self.group_list.clone();
        let mut aggregated = self.aggregated_group_list.clone();
        for group in &published.groups {
            let path = format!("/apis/{}", group.name);
            if self.legacy.contains_key(&path) {
                continue;
            }
            let mut entry = group.api_group();
            group_list.push(entry.clone());
            entry["kind"] = "APIGroup".into();
            entry["apiVersion"] = "v1".into();
            legacy.insert(path, document(&entry));
            for version in &group.versions {
                if let Some(list) = group.api_resource_list(&version.version) {
                    let path = format!("/apis/{}/{}", group.name, version.version);
                    legacy.insert(path, document(&list));
                }
            }
            aggregated.push(group.aggregated());
        }
        legacy.insert(
            "/apis".to_owned(),
            document(&json!({"kind": "APIGroupList", "apiVersion": "v1", "groups": group_list})),
        );
        CustomDocuments {
            hash: published.hash.clone(),
            legacy,
            aggregated_groups: aggregated_list(&aggregated),
        }
    }

    /// The document `make` builds from `local`, built again only when the aggregator or
    /// `local` has changed.
    fn merged(
        &self,
        key: &'static str,
        aggregator: &Aggregator,
        local: &Document,
        make: impl FnOnce() -> Value,
    ) -> Arc<Document> {
        let stamp = (aggregator.generation(), local.etag().clone());
        let lock = || self.merged.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((made_at, found)) = lock().get(key)
            && *made_at == stamp
        {
            return found.clone();
        }
        let made = Arc::new(document(&make()));
        lock().insert(key, (stamp, made.clone()));
        made
    }

    /// The answer to a GET of a discovery path, or `None` if `path` is not one. `/api` and
    /// `/apis` answer in the aggregated form when `accept` prefers it. With an
    /// `aggregator`, `/apis` also lists what extension API servers serve.
    #[must_use]
    pub fn respond(
        &self,
        path: &str,
        request: &HeaderMap,
        aggregator: Option<&Aggregator>,
    ) -> Option<Response<Body>> {
        let path = path
            .strip_suffix('/')
            .filter(|p| !p.is_empty())
            .unwrap_or(path);
        let custom = self.custom_documents();
        let aggregated = match path {
            "/api" => Some(&self.aggregated_core),
            "/apis" => Some(
                custom
                    .as_ref()
                    .map_or(&self.aggregated_groups, |c| &c.aggregated_groups),
            ),
            _ => None,
        };
        let aggregator = aggregator.filter(|_| path == "/apis");
        if let Some(aggregated) = aggregated
            && wants_aggregated(request)
        {
            let Some(aggregator) = aggregator else {
                return Some(aggregated.respond(request, AGGREGATED));
            };
            let merged = self.merged("aggregated", aggregator, aggregated, || {
                let local = serde_json::from_slice(&aggregated.plain()).unwrap_or_default();
                aggregator.discovery(&local)
            });
            return Some(merged.respond(request, AGGREGATED));
        }
        let local = custom
            .as_ref()
            .and_then(|c| c.legacy.get(path))
            .or_else(|| self.legacy.get(path))?;
        let Some(aggregator) = aggregator else {
            return Some(local.respond(request, JSON));
        };
        let merged = self.merged("groups", aggregator, local, || {
            let mut own: Value = serde_json::from_slice(&local.plain()).unwrap_or_default();
            let mut list = aggregator.api_group_list();
            let name = |group: &Value| group["name"].as_str().unwrap_or_default().to_owned();
            let (Some(registered), Some(own)) =
                (list["groups"].as_array_mut(), own["groups"].as_array_mut())
            else {
                return own;
            };
            // A group of this server is listed from the moment it is served, registered
            // with the aggregator or not yet.
            let known: Vec<String> = registered.iter().map(name).collect();
            registered.extend(own.drain(..).filter(|group| !known.contains(&name(group))));
            list
        });
        Some(merged.respond(request, JSON))
    }
}

/// Whether the first acceptable media type of the request is the aggregated form.
fn wants_aggregated(request: &HeaderMap) -> bool {
    let accept = request
        .get_all(http::header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','));
    for clause in accept {
        let mut parts = clause.split(';').map(str::trim);
        let media_type = parts.next().unwrap_or_default();
        let parameters: Vec<&str> = parts.filter(|p| !p.starts_with("q=")).collect();
        let has = |parameter: &str| parameters.contains(&parameter);
        match media_type {
            "application/json" if parameters.is_empty() => return false,
            "application/json"
                if has("g=apidiscovery.k8s.io")
                    && has("v=v2")
                    && has("as=APIGroupDiscoveryList") =>
            {
                return true;
            }
            "*/*" | "application/*" => return false,
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use http::header::ACCEPT;
    use http::{HeaderValue, StatusCode};
    use http_body_util::BodyExt;

    use super::*;

    async fn body(discovery: &Discovery, path: &str, accept: Option<&'static str>) -> Value {
        let mut request = HeaderMap::new();
        if let Some(accept) = accept {
            request.insert(ACCEPT, HeaderValue::from_static(accept));
        }
        let response = discovery.respond(path, &request, None).unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn vendored(name: &str) -> Value {
        let path = format!(
            "{}/../../vendor/kubernetes/v1.38.0/discovery/{name}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    /// The paths at which two documents differ, for a failure that can be read.
    fn differences(path: &str, ours: &Value, theirs: &Value, found: &mut Vec<String>) {
        match (ours, theirs) {
            (Value::Object(a), Value::Object(b)) => {
                for key in a.keys().chain(b.keys().filter(|key| !a.contains_key(*key))) {
                    let (a, b) = (
                        a.get(key).unwrap_or(&Value::Null),
                        b.get(key).unwrap_or(&Value::Null),
                    );
                    differences(&format!("{path}.{key}"), a, b, found);
                }
            }
            (Value::Array(a), Value::Array(b)) if a.len() == b.len() => {
                for (index, (a, b)) in a.iter().zip(b).enumerate() {
                    let name = a.get("name").or(a.get("resource")).and_then(Value::as_str);
                    let step = name.map_or(index.to_string(), str::to_owned);
                    differences(&format!("{path}[{step}]"), a, b, found);
                }
            }
            (a, b) if a != b => {
                let cut = |v: &Value| v.to_string().chars().take(300).collect::<String>();
                found.push(format!("{path}: {} != {}", cut(a), cut(b)));
            }
            _ => {}
        }
    }

    fn assert_same(ours: &Value, theirs: &Value) {
        let mut found = Vec::new();
        differences("", ours, theirs, &mut found);
        assert!(found.is_empty(), "{}", found.join("\n"));
    }

    #[tokio::test]
    async fn legacy_documents_match_upstream() {
        let discovery = Discovery::builtin("10.10.10.10:8050");
        assert_same(&body(&discovery, "/api", None).await, &vendored("api"));
        let mut core = vendored("api__v1");
        let resources = core["resources"].as_array_mut().unwrap();
        resources.retain(|resource| resource["name"] != "componentstatuses");
        assert_same(&body(&discovery, "/api/v1", None).await, &core);
        assert_same(
            &body(&discovery, "/apis/apps", None).await,
            &vendored("apis__apps"),
        );
        assert_same(
            &body(&discovery, "/apis/apps/v1/", None).await,
            &vendored("apis__apps__v1"),
        );
        assert_same(
            &body(&discovery, "/apis/autoscaling/v1", None).await,
            &vendored("apis__autoscaling__v1"),
        );
        assert!(
            discovery
                .respond("/apis/nope", &HeaderMap::new(), None)
                .is_none()
        );
        assert!(
            discovery
                .respond("/apis/certificates.k8s.io/v1beta1", &HeaderMap::new(), None)
                .is_none()
        );
    }

    #[tokio::test]
    async fn group_list_holds_the_stable_versions_of_upstream() {
        let discovery = Discovery::builtin("a:1");
        let mut ours = body(&discovery, "/apis", None).await;
        let listed = ours["groups"].as_array_mut().unwrap();
        listed.retain(|group| group["name"] != GROUP);
        let mut theirs = vendored("apis");
        let groups = theirs["groups"].as_array_mut().unwrap();
        groups.retain(|g| served(g["preferredVersion"]["version"].as_str().unwrap()));
        for group in groups {
            let versions = group["versions"].as_array_mut().unwrap();
            versions.retain(|v| served(v["version"].as_str().unwrap()));
        }
        assert_same(&ours, &theirs);
    }

    #[tokio::test]
    async fn aggregated_form_is_negotiated() {
        let discovery = Discovery::builtin("a:1");
        let accept = "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList,\
                      application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList,\
                      application/json";
        let ours = body(&discovery, "/apis", Some(accept)).await;
        assert_eq!(ours["kind"], "APIGroupDiscoveryList");
        let theirs = vendored("aggregated_v2");
        let find = |list: &Value, name: &str| {
            let items = list["items"].as_array().unwrap();
            items
                .iter()
                .find(|g| g["metadata"]["name"] == name)
                .cloned()
        };
        for name in ["apps", "batch", "rbac.authorization.k8s.io", "autoscaling"] {
            assert_same(&find(&ours, name).unwrap(), &find(&theirs, name).unwrap());
        }
        assert!(find(&ours, "internal.apiserver.k8s.io").is_none());

        let core = body(&discovery, "/api", Some(accept)).await;
        let version = &core["items"][0]["versions"][0];
        assert_eq!(core["items"][0]["metadata"], json!({}));
        assert_eq!(version["version"], "v1");
        let resources = version["resources"].as_array().unwrap();
        let pods = resources.iter().find(|r| r["resource"] == "pods").unwrap();
        assert_eq!(
            pods["responseKind"],
            json!({"group": "", "version": "", "kind": "Pod"})
        );
        let subresources = pods["subresources"].as_array().unwrap();
        let eviction = subresources
            .iter()
            .find(|s| s["subresource"] == "eviction")
            .unwrap();
        assert_eq!(eviction["responseKind"]["group"], "policy");
        assert_eq!(
            body(&discovery, "/apis", Some("application/json")).await["kind"],
            "APIGroupList"
        );
    }
}
