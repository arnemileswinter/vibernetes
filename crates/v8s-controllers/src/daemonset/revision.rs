//! The revisions of a DaemonSet: each ControllerRevision holds one pod template as the patch
//! that restores it.

use std::collections::BTreeSet;

use k8s_openapi::api::apps::v1::ControllerRevision;
use k8s_openapi::apimachinery::pkg::runtime::RawExtension;
use serde_json::{Value, json};

use super::pod::UNIQUE_LABEL;
use crate::framework::Owner;

/// The patch that puts `template` back into a DaemonSet. The marker makes a strategic merge
/// replace the template instead of merging into it.
pub(super) fn template_patch(template: &Value) -> Value {
    let mut template = template.clone();
    if let Some(template) = template.as_object_mut() {
        template.insert("$patch".to_owned(), "replace".into());
    }
    json!({"spec": {"template": template}})
}

pub(super) fn holds(revision: &ControllerRevision, patch: &Value) -> bool {
    let RawExtension(data) = &revision.data;
    data == patch
}

pub(super) fn number(revision: &ControllerRevision) -> i64 {
    revision.revision.unwrap_or(0)
}

pub(super) fn name(revision: &ControllerRevision) -> &str {
    revision.metadata.name.as_deref().unwrap_or_default()
}

/// The hash that names the revision on the pods made from it.
pub(super) fn hash(revision: &ControllerRevision) -> &str {
    revision
        .metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(UNIQUE_LABEL))
        .map_or("", String::as_str)
}

pub(super) fn max_number(revisions: &[ControllerRevision]) -> i64 {
    revisions.iter().map(number).max().unwrap_or(0).max(0)
}

/// Of several revisions holding the current template, the one to keep: the highest numbered,
/// the last of those.
pub(super) fn keeper(current: &[ControllerRevision]) -> Option<&ControllerRevision> {
    current.iter().max_by_key(|revision| number(revision))
}

/// The revision object for a template. It takes the template's labels so that the
/// DaemonSet's selector finds it, and the DaemonSet's annotations.
pub(super) fn new_revision(
    owner: &Owner<'_>,
    template: &Value,
    annotations: &Value,
    hash: &str,
    number: i64,
) -> Value {
    let mut labels = match template.pointer("/metadata/labels") {
        Some(Value::Object(labels)) => labels.clone(),
        _ => serde_json::Map::new(),
    };
    labels.insert(UNIQUE_LABEL.to_owned(), hash.into());
    let mut revision = json!({
        "apiVersion": "apps/v1",
        "kind": "ControllerRevision",
        "metadata": {
            "name": format!("{}-{hash}", owner.meta.name),
            "namespace": &*owner.meta.namespace,
            "labels": labels,
            "ownerReferences": [owner.controller_reference()],
        },
        "data": template_patch(template),
        "revision": number,
    });
    if annotations.as_object().is_some_and(|map| !map.is_empty()) {
        revision["metadata"]["annotations"] = annotations.clone();
    }
    revision
}

/// The old revisions beyond `limit` that no pod was made from, oldest first.
pub(super) fn surplus<'a>(
    old: &'a [ControllerRevision],
    live_hashes: &BTreeSet<String>,
    limit: usize,
) -> Vec<&'a ControllerRevision> {
    let excess = old.len().saturating_sub(limit);
    let mut oldest_first: Vec<&ControllerRevision> = old.iter().collect();
    oldest_first.sort_by_key(|revision| number(revision));
    oldest_first
        .into_iter()
        .filter(|revision| !live_hashes.contains(hash(revision)))
        .take(excess)
        .collect()
}

#[cfg(test)]
mod tests {
    use v8s_api::meta::ObjectMeta;

    use super::*;
    use crate::framework::resource::DAEMON_SETS;

    fn revision(name: &str, number: i64, data: &Value) -> ControllerRevision {
        serde_json::from_value(json!({
            "metadata": {"name": name, "labels": {"controller-revision-hash": name}},
            "data": data,
            "revision": number,
        }))
        .unwrap()
    }

    #[test]
    fn a_revision_holds_the_template_as_a_replacing_patch() {
        let template = json!({"metadata": {"labels": {"a": "b"}}, "spec": {"containers": []}});
        let patch = template_patch(&template);
        assert_eq!(
            patch.to_string(),
            r#"{"spec":{"template":{"$patch":"replace","metadata":{"labels":{"a":"b"}},"spec":{"containers":[]}}}}"#
        );
        assert!(holds(&revision("r", 1, &patch), &patch));
        let other = template_patch(&json!({"spec": {"containers": [{"name": "c"}]}}));
        assert!(!holds(&revision("r", 1, &patch), &other));
        assert!(!holds(&ControllerRevision::default(), &patch));
    }

    #[test]
    fn a_new_revision_is_named_and_labelled_by_the_hash() {
        let meta = ObjectMeta::from_json(
            json!({"metadata": {"name": "agent", "namespace": "ns", "uid": "u1"}})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        let owner = Owner {
            resource: &DAEMON_SETS,
            api_version: "apps/v1",
            kind: "DaemonSet",
            meta: &meta,
        };
        let template = json!({"metadata": {"labels": {"app": "agent"}}, "spec": {}});
        let made = new_revision(&owner, &template, &json!({"note": "x"}), "abc", 3);
        assert_eq!(
            made,
            json!({
                "apiVersion": "apps/v1",
                "kind": "ControllerRevision",
                "metadata": {
                    "name": "agent-abc",
                    "namespace": "ns",
                    "labels": {"app": "agent", "controller-revision-hash": "abc"},
                    "annotations": {"note": "x"},
                    "ownerReferences": [{
                        "apiVersion": "apps/v1", "kind": "DaemonSet", "name": "agent",
                        "uid": "u1", "controller": true, "blockOwnerDeletion": true,
                    }],
                },
                "data": {"spec": {"template": {
                    "$patch": "replace",
                    "metadata": {"labels": {"app": "agent"}},
                    "spec": {},
                }}},
                "revision": 3,
            })
        );
        let typed: ControllerRevision = serde_json::from_value(made).unwrap();
        assert_eq!(hash(&typed), "abc");
        assert!(holds(&typed, &template_patch(&template)));
        let plain = new_revision(&owner, &template, &Value::Null, "abc", 3);
        assert!(plain["metadata"].get("annotations").is_none());
    }

    #[test]
    fn the_highest_numbered_duplicate_is_kept() {
        let data = json!({});
        let revisions = [
            revision("a", 2, &data),
            revision("b", 5, &data),
            revision("c", 5, &data),
            revision("d", 1, &data),
        ];
        assert_eq!(name(keeper(&revisions).unwrap()), "c");
        assert!(keeper(&[]).is_none());
        assert_eq!(max_number(&revisions), 5);
        assert_eq!(max_number(&[]), 0);
    }

    #[test]
    fn surplus_revisions_are_the_oldest_without_pods() {
        let data = json!({});
        let old = [
            revision("r3", 3, &data),
            revision("r1", 1, &data),
            revision("r4", 4, &data),
            revision("r2", 2, &data),
        ];
        let names = |live: &[&str], limit| -> Vec<String> {
            let live = live.iter().map(|hash| (*hash).to_owned()).collect();
            surplus(&old, &live, limit)
                .into_iter()
                .map(|revision| name(revision).to_owned())
                .collect()
        };
        assert_eq!(names(&[], 10), Vec::<String>::new());
        assert_eq!(names(&[], 4), Vec::<String>::new());
        assert_eq!(names(&[], 2), ["r1", "r2"]);
        assert_eq!(names(&[], 0), ["r1", "r2", "r3", "r4"]);
        // A revision with pods stays and the next oldest goes in its place.
        assert_eq!(names(&["r1"], 2), ["r2", "r3"]);
        assert_eq!(names(&["r1", "r2", "r3", "r4"], 0), Vec::<String>::new());
    }
}
