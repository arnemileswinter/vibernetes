//! Discovery across local and remote group-versions, as functions over documents.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};

use serde_json::{Map, Value, json};

use super::apiservice::{ApiService, GROUP};
use super::priority::{self, compare_versions, sorted_by_group_and_version};

/// The media type of aggregated discovery, to ask extension API servers for.
pub const AGGREGATED_ACCEPT: &str =
    "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList,application/json";

/// The aggregation API sorts before every other group.
const OWN_GROUP_PRIORITY: i64 = 20001;

/// What is known of the resources of one remote group-version.
#[derive(Debug, Clone, PartialEq)]
pub struct RemoteVersion {
    pub group: String,
    pub version: String,
    /// The `APIVersionDiscovery` last fetched, if any was.
    pub discovery: Option<Value>,
    /// The last fetch failed.
    pub stale: bool,
}

/// The `APIVersionDiscovery` of one group-version in an `APIGroupDiscoveryList`.
#[must_use]
pub fn version_in_aggregated(document: &Value, group: &str, version: &str) -> Option<Value> {
    document["items"]
        .as_array()?
        .iter()
        .find(|g| g["metadata"]["name"].as_str().unwrap_or_default() == group)?["versions"]
        .as_array()?
        .iter()
        .find(|v| v["version"] == version)
        .cloned()
}

/// The `APIVersionDiscovery` an `APIResourceList`, the unaggregated discovery document of
/// a group-version, amounts to.
#[must_use]
pub fn version_from_resource_list(document: &Value, group: &str, version: &str) -> Value {
    let kind = |resource: &Value| {
        json!({
            "group": resource["group"].as_str().unwrap_or(group),
            "version": resource["version"].as_str().unwrap_or(version),
            "kind": resource["kind"].as_str().unwrap_or_default(),
        })
    };
    let empty = Vec::new();
    let listed = document["resources"].as_array().unwrap_or(&empty);
    let mut resources: Vec<Value> = Vec::new();
    let mut places: HashMap<&str, usize> = HashMap::new();
    for resource in listed {
        let name = resource["name"].as_str().unwrap_or_default();
        if name.contains('/') {
            continue;
        }
        let mut entry = json!({
            "resource": name,
            "responseKind": kind(resource),
            "scope": if resource["namespaced"] == true { "Namespaced" } else { "Cluster" },
            "singularResource": resource["singularName"].as_str().unwrap_or_default(),
            "verbs": resource["verbs"].as_array().cloned().unwrap_or_default(),
        });
        for key in ["shortNames", "categories"] {
            if let Some(list) = resource[key].as_array().filter(|l| !l.is_empty()) {
                entry[key] = list.clone().into();
            }
        }
        places.entry(name).or_insert(resources.len());
        resources.push(entry);
    }
    for resource in listed {
        let Some((parent, subresource)) = resource["name"]
            .as_str()
            .and_then(|name| name.split_once('/'))
        else {
            continue;
        };
        let entry = json!({
            "subresource": subresource,
            "responseKind": kind(resource),
            "verbs": resource["verbs"].as_array().cloned().unwrap_or_default(),
        });
        if let Some(parent) = places.get(parent).and_then(|at| resources.get_mut(*at)) {
            match parent["subresources"].as_array_mut() {
                Some(list) => list.push(entry),
                None => parent["subresources"] = json!([entry]),
            }
        }
    }
    json!({"version": version, "resources": resources})
}

fn priorities(services: &[ApiService]) -> BTreeMap<(&str, &str), (i64, i64)> {
    services
        .iter()
        .map(|s| {
            (
                (s.spec.group.as_str(), s.spec.version.as_str()),
                (s.spec.group_priority_minimum, s.spec.version_priority),
            )
        })
        .collect()
}

/// The aggregated discovery document (`APIGroupDiscoveryList`) of everything served:
/// the local document plus the remote group-versions, a remote one replacing a local one
/// of the same name. Groups go by their highest `groupPriorityMinimum`, then by name;
/// versions by `versionPriority`, then by maturity. `local` holds either `/apis` or
/// `/api`; remote versions of the other are left out.
#[must_use]
pub fn merge_aggregated(local: &Value, remote: &[RemoteVersion], services: &[ApiService]) -> Value {
    let priorities = priorities(services);
    let priority = |group: &str, version: &str| {
        if group == GROUP {
            return (OWN_GROUP_PRIORITY, 0);
        }
        priorities
            .get(&(group, version))
            .copied()
            .or_else(|| priority::builtin(group, version))
            .unwrap_or(priority::CUSTOM)
    };
    let mut groups: BTreeMap<String, (Value, Vec<Value>)> = BTreeMap::new();
    let empty = Vec::new();
    for group in local["items"].as_array().unwrap_or(&empty) {
        let name = group["metadata"]["name"].as_str().unwrap_or_default();
        let versions = group["versions"].as_array().cloned().unwrap_or_default();
        groups.insert(name.to_owned(), (group.clone(), versions));
    }
    let core = groups.contains_key("");
    for version in remote.iter().filter(|v| v.group.is_empty() == core) {
        let mut entry = version
            .discovery
            .clone()
            .unwrap_or_else(|| json!({"version": version.version}));
        entry["freshness"] = if version.stale { "Stale" } else { "Current" }.into();
        let (_, versions) = groups.entry(version.group.clone()).or_insert_with(|| {
            let group = json!({"metadata": {"name": version.group, "creationTimestamp": null}});
            (group, Vec::new())
        });
        versions.retain(|v| v["version"] != version.version.as_str());
        versions.push(entry);
    }
    let mut items: Vec<(i64, String, Value)> = groups
        .into_iter()
        .map(|(name, (mut group, mut versions))| {
            let version_name = |v: &Value| v["version"].as_str().unwrap_or_default().to_owned();
            versions.sort_by(|a, b| {
                let (a, b) = (version_name(a), version_name(b));
                priority(&name, &b)
                    .1
                    .cmp(&priority(&name, &a).1)
                    .then_with(|| compare_versions(&b, &a))
            });
            let highest = versions
                .iter()
                .map(|v| priority(&name, &version_name(v)).0)
                .max()
                .unwrap_or(0);
            group["versions"] = versions.into();
            (highest, name, group)
        })
        .collect();
    items.sort_by(|a, b| (Reverse(a.0), &a.1).cmp(&(Reverse(b.0), &b.1)));
    let mut merged = Map::new();
    for (key, value) in local.as_object().into_iter().flatten() {
        if key != "items" {
            merged.insert(key.clone(), value.clone());
        }
    }
    merged
        .entry("kind")
        .or_insert_with(|| "APIGroupDiscoveryList".into());
    merged
        .entry("apiVersion")
        .or_insert_with(|| "apidiscovery.k8s.io/v2".into());
    merged.insert(
        "items".to_owned(),
        items.into_iter().map(|(_, _, group)| group).collect(),
    );
    Value::Object(merged)
}

fn group_version(group: &str, version: &str) -> Value {
    json!({"groupVersion": format!("{group}/{version}"), "version": version})
}

/// The unaggregated `/apis` document (`APIGroupList`): the aggregation API first, then
/// one group per group of APIServices, whether available or not, the preferred version
/// being the first in order.
#[must_use]
pub fn api_group_list(services: &[ApiService]) -> Value {
    let mut groups = vec![json!({
        "name": GROUP,
        "versions": [group_version(GROUP, "v1")],
        "preferredVersion": group_version(GROUP, "v1"),
    })];
    let registered = services
        .iter()
        .filter(|s| !s.spec.group.is_empty() && s.spec.group != GROUP)
        .collect();
    for group in sorted_by_group_and_version(registered) {
        let name = &group[0].spec.group;
        let versions: Vec<Value> = group
            .iter()
            .map(|s| group_version(name, &s.spec.version))
            .collect();
        groups.push(json!({
            "name": name,
            "preferredVersion": versions[0],
            "versions": versions,
        }));
    }
    json!({"kind": "APIGroupList", "apiVersion": "v1", "groups": groups})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregator::apiservice::{Metadata, Spec};

    fn service(
        group: &str,
        version: &str,
        group_priority: i64,
        version_priority: i64,
    ) -> ApiService {
        ApiService {
            metadata: Metadata {
                name: format!("{version}.{group}"),
                ..Metadata::default()
            },
            spec: Spec {
                group: group.to_owned(),
                version: version.to_owned(),
                group_priority_minimum: group_priority,
                version_priority,
                ..Spec::default()
            },
            ..ApiService::default()
        }
    }

    fn local_group(name: &str, versions: &[&str]) -> Value {
        let versions: Vec<Value> = versions
            .iter()
            .map(|v| json!({"version": v, "resources": [], "freshness": "Current"}))
            .collect();
        json!({"metadata": {"name": name, "creationTimestamp": null}, "versions": versions})
    }

    fn shape(document: &Value) -> Vec<(String, Vec<String>)> {
        document["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| {
                let versions = g["versions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| {
                        format!(
                            "{}:{}",
                            v["version"].as_str().unwrap(),
                            v["freshness"].as_str().unwrap()
                        )
                    })
                    .collect();
                (g["metadata"]["name"].as_str().unwrap().to_owned(), versions)
            })
            .collect()
    }

    #[test]
    fn aggregated_discovery_merges_remote_versions_in_priority_order() {
        let local = json!({
            "kind": "APIGroupDiscoveryList",
            "apiVersion": "apidiscovery.k8s.io/v2",
            "metadata": {},
            "items": [
                local_group("stable.example.com", &["v1"]),
                local_group("autoscaling", &["v1", "v2"]),
                local_group("apps", &["v1"]),
                local_group(GROUP, &["v1"]),
                local_group("zzz.example.com", &["v1beta1", "v1"]),
            ],
        });
        let services = [
            service("apps", "v1", 17800, 15),
            service("autoscaling", "v1", 17500, 15),
            service("autoscaling", "v2", 17500, 30),
            service("wardle.example.com", "v1alpha1", 2000, 200),
            service("wardle.example.com", "v1beta1", 2000, 200),
            service("stable.example.com", "v2", 1000, 100),
        ];
        let flunders = json!({"version": "v1alpha1", "resources": [{"resource": "flunders"}]});
        let remote = [
            RemoteVersion {
                group: "wardle.example.com".to_owned(),
                version: "v1alpha1".to_owned(),
                discovery: Some(flunders.clone()),
                stale: false,
            },
            RemoteVersion {
                group: "wardle.example.com".to_owned(),
                version: "v1beta1".to_owned(),
                discovery: None,
                stale: true,
            },
            RemoteVersion {
                group: "stable.example.com".to_owned(),
                version: "v2".to_owned(),
                discovery: None,
                stale: false,
            },
            RemoteVersion {
                group: String::new(),
                version: "v2".to_owned(),
                discovery: None,
                stale: false,
            },
        ];
        let merged = merge_aggregated(&local, &remote, &services);
        let expected: Vec<(String, Vec<String>)> = [
            (GROUP, vec!["v1:Current"]),
            ("apps", vec!["v1:Current"]),
            ("autoscaling", vec!["v2:Current", "v1:Current"]),
            (
                "wardle.example.com",
                vec!["v1beta1:Stale", "v1alpha1:Current"],
            ),
            ("stable.example.com", vec!["v2:Current", "v1:Current"]),
            ("zzz.example.com", vec!["v1:Current", "v1beta1:Current"]),
        ]
        .into_iter()
        .map(|(g, v)| (g.to_owned(), v.into_iter().map(str::to_owned).collect()))
        .collect();
        assert_eq!(shape(&merged), expected);
        assert_eq!(merged["kind"], "APIGroupDiscoveryList");
        assert_eq!(merged["metadata"], json!({}));
        let wardle = &merged["items"][3]["versions"][1];
        assert_eq!(wardle["resources"], flunders["resources"]);
        assert_eq!(merged["items"][3]["metadata"]["name"], "wardle.example.com");
    }

    #[test]
    fn a_remote_version_replaces_the_local_one_of_the_same_name() {
        let local = json!({"items": [local_group("metrics.k8s.io", &["v1beta1"])]});
        let remote = [RemoteVersion {
            group: "metrics.k8s.io".to_owned(),
            version: "v1beta1".to_owned(),
            discovery: Some(json!({"version": "v1beta1", "resources": [{"resource": "pods"}]})),
            stale: false,
        }];
        let merged = merge_aggregated(&local, &remote, &[]);
        let versions = merged["items"][0]["versions"].as_array().unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0]["resources"][0]["resource"], "pods");
    }

    #[test]
    fn unaggregated_discovery_converts_to_the_aggregated_form() {
        let list = json!({
            "kind": "APIResourceList",
            "groupVersion": "wardle.example.com/v1alpha1",
            "resources": [
                {"name": "flunders", "singularName": "flunder", "namespaced": true, "kind": "Flunder",
                 "verbs": ["get", "list"], "shortNames": ["fl"]},
                {"name": "flunders/status", "singularName": "", "namespaced": true, "kind": "Flunder",
                 "verbs": ["get", "update"]},
                {"name": "fischers", "singularName": "", "namespaced": false, "kind": "Fischer",
                 "verbs": ["get"]},
            ],
        });
        let converted = version_from_resource_list(&list, "wardle.example.com", "v1alpha1");
        let kind = |kind: &str| json!({"group": "wardle.example.com", "version": "v1alpha1", "kind": kind});
        assert_eq!(
            converted,
            json!({"version": "v1alpha1", "resources": [
                {"resource": "flunders", "responseKind": kind("Flunder"), "scope": "Namespaced",
                 "singularResource": "flunder", "verbs": ["get", "list"], "shortNames": ["fl"],
                 "subresources": [{"subresource": "status", "responseKind": kind("Flunder"),
                    "verbs": ["get", "update"]}]},
                {"resource": "fischers", "responseKind": kind("Fischer"), "scope": "Cluster",
                 "singularResource": "", "verbs": ["get"]},
            ]})
        );
    }

    #[test]
    fn every_subresource_finds_the_first_resource_of_its_parent_name() {
        let named = |name: String| json!({"name": name, "kind": "K", "verbs": ["get"]});
        let mut resources: Vec<Value> = (0..20_000).map(|i| named(format!("r{i}"))).collect();
        resources.push(named("r0".to_owned()));
        resources.extend((0..20_000).map(|i| named(format!("r{i}/status"))));
        resources.push(named("missing/status".to_owned()));
        let version = version_from_resource_list(&json!({"resources": resources}), "g", "v1");
        let resources = version["resources"].as_array().unwrap();
        assert_eq!(resources.len(), 20_001);
        let subresources = |at: usize| resources[at]["subresources"].as_array().map(Vec::len);
        assert!((0..20_000).all(|at| subresources(at) == Some(1)));
        assert_eq!(subresources(20_000), None);
    }

    #[test]
    fn the_group_list_names_every_registered_group_once() {
        let services = [
            service("", "v1", 18000, 1),
            service("wardle.example.com", "v1alpha1", 2000, 200),
            service("wardle.example.com", "v1beta1", 2000, 200),
            service("apps", "v1", 17800, 15),
        ];
        let list = api_group_list(&services);
        let names: Vec<&str> = list["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, [GROUP, "apps", "wardle.example.com"]);
        let wardle = &list["groups"][2];
        assert_eq!(
            wardle["preferredVersion"],
            json!({"groupVersion": "wardle.example.com/v1beta1", "version": "v1beta1"})
        );
        assert_eq!(wardle["versions"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn a_group_version_is_found_in_an_aggregated_document() {
        let document = json!({"items": [local_group("apps", &["v1"])]});
        assert!(version_in_aggregated(&document, "apps", "v1").is_some());
        assert!(version_in_aggregated(&document, "apps", "v2").is_none());
        assert!(version_in_aggregated(&document, "batch", "v1").is_none());
    }
}
