//! OpenAPI across local and remote group-versions, as functions over documents.

use serde_json::{Map, Value, json};

fn object_mut<'a>(document: &'a mut Value, key: &str) -> Option<&'a mut Map<String, Value>> {
    let top = document.as_object_mut()?;
    top.entry(key)
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
}

/// Adds to the local OpenAPI v2 document what an extension API server documents for
/// its group: the paths under `/apis/<group>/` and the definitions and parameters it
/// brings. What the local document already has under the same name stays as it is.
pub fn merge_v2(local: &mut Value, remote: &Value, group: &str) {
    let prefix = format!("/apis/{group}/");
    let group_root = format!("/apis/{group}");
    if let (Some(paths), Some(remote_paths)) =
        (object_mut(local, "paths"), remote["paths"].as_object())
    {
        for (path, item) in remote_paths {
            if (path.starts_with(&prefix) || *path == group_root) && !paths.contains_key(path) {
                paths.insert(path.clone(), item.clone());
            }
        }
    }
    for section in ["definitions", "parameters"] {
        let Some(remote_entries) = remote[section].as_object().filter(|e| !e.is_empty()) else {
            continue;
        };
        if let Some(entries) = object_mut(local, section) {
            for (name, entry) in remote_entries {
                if !entries.contains_key(name) {
                    entries.insert(name.clone(), entry.clone());
                }
            }
        }
    }
}

/// The path of a group-version in the OpenAPI v3 index, and of its document below
/// `/openapi/v3/`.
#[must_use]
pub fn v3_key(group: &str, version: &str) -> String {
    if group.is_empty() {
        format!("api/{version}")
    } else {
        format!("apis/{group}/{version}")
    }
}

/// Adds remote group-versions to the local OpenAPI v3 index. `remote` pairs a
/// [`v3_key`] with the `serverRelativeURL` the extension API server gives for it, whose
/// path this server proxies.
pub fn merge_v3_index(local: &mut Value, remote: &[(String, String)]) {
    if let Some(paths) = object_mut(local, "paths") {
        for (key, url) in remote {
            paths.insert(key.clone(), json!({"serverRelativeURL": url}));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_takes_the_group_of_the_remote_document_and_keeps_local_entries() {
        let mut local = json!({
            "swagger": "2.0",
            "paths": {"/api/v1/pods": {"get": {"operationId": "local"}}},
            "definitions": {"io.k8s.ObjectMeta": {"description": "local"}},
        });
        let remote = json!({
            "paths": {
                "/apis/wardle.example.com/v1alpha1/flunders": {"get": {}},
                "/apis/wardle.example.com": {"get": {}},
                "/api/v1/pods": {"get": {"operationId": "remote"}},
                "/apis/wardle.example.community/v1/x": {"get": {}},
            },
            "definitions": {
                "io.k8s.ObjectMeta": {"description": "remote"},
                "com.example.wardle.Flunder": {"type": "object"},
            },
            "parameters": {"pretty": {"in": "query"}},
        });
        merge_v2(&mut local, &remote, "wardle.example.com");
        assert_eq!(
            local,
            json!({
                "swagger": "2.0",
                "paths": {
                    "/api/v1/pods": {"get": {"operationId": "local"}},
                    "/apis/wardle.example.com/v1alpha1/flunders": {"get": {}},
                    "/apis/wardle.example.com": {"get": {}},
                },
                "definitions": {
                    "io.k8s.ObjectMeta": {"description": "local"},
                    "com.example.wardle.Flunder": {"type": "object"},
                },
                "parameters": {"pretty": {"in": "query"}},
            })
        );
    }

    #[test]
    fn the_v3_index_lists_remote_group_versions() {
        let mut local =
            json!({"paths": {"api/v1": {"serverRelativeURL": "/openapi/v3/api/v1?hash=A"}}});
        let key = v3_key("wardle.example.com", "v1alpha1");
        let url = "/openapi/v3/apis/wardle.example.com/v1alpha1?hash=B".to_owned();
        merge_v3_index(&mut local, &[(key, url.clone())]);
        assert_eq!(
            local["paths"]["apis/wardle.example.com/v1alpha1"]["serverRelativeURL"],
            url
        );
        assert_eq!(local["paths"].as_object().unwrap().len(), 2);
        assert_eq!(v3_key("", "v1"), "api/v1");
    }
}
