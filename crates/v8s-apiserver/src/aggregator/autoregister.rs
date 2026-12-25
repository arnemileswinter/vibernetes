//! Keeps a `Local` APIService for every group-version this server serves itself.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde_json::{Value, json};
use v8s_api::client::{DeleteOptions, Preconditions};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::status::Status;

use super::apiservice::{AUTOMANAGED_LABEL, GROUP};
use super::priority;
use crate::registry::{Registry, WriteOptions, system_user};

pub static API_SERVICES: GroupVersionResource =
    GroupVersionResource::from_static(GROUP, "v1", "apiservices");

/// The APIService is written once, when the server starts, and left to its editors after.
const ON_START: &str = "onstart";
/// The APIService follows the served group-versions for as long as the server runs.
const CONTINUOUS: &str = "true";

pub const USER: &str = "system:apiserver";

/// The APIServices that should exist for the served group-versions: built-in ones with
/// their upstream priorities, synced on start; all others as custom resource groups,
/// synced continuously. The aggregation API itself has none, as upstream.
pub fn desired<'a>(served: impl Iterator<Item = (&'a str, &'a str)>) -> BTreeMap<String, Value> {
    let mut desired = BTreeMap::new();
    for (group, version) in served.filter(|(group, _)| *group != GROUP) {
        let (sync, (group_priority, version_priority)) = match priority::builtin(group, version) {
            Some(priority) => (ON_START, priority),
            None => (CONTINUOUS, priority::CUSTOM),
        };
        let name = format!("{version}.{group}");
        desired.entry(name.clone()).or_insert_with(|| {
            json!({
                "apiVersion": "apiregistration.k8s.io/v1",
                "kind": "APIService",
                "metadata": {"name": name, "labels": {AUTOMANAGED_LABEL: sync}},
                "spec": {
                    "group": group,
                    "version": version,
                    "groupPriorityMinimum": group_priority,
                    "versionPriority": version_priority,
                },
            })
        });
    }
    desired
}

#[derive(Debug, PartialEq)]
pub enum Action {
    Nothing,
    Create(Value),
    Update(Value),
    Delete { uid: String },
}

fn sync_type(object: &Value) -> &str {
    object["metadata"]["labels"][AUTOMANAGED_LABEL]
        .as_str()
        .unwrap_or_default()
}

/// What to do about one APIService name. `synced`: it was brought in line once already;
/// `at_start`: it existed when the server started.
#[must_use]
pub fn decide(
    desired: Option<&Value>,
    current: Option<&Value>,
    synced: bool,
    at_start: bool,
) -> Action {
    let (desired, current) = match (desired, current) {
        (None, None) => return Action::Nothing,
        (Some(desired), _) if sync_type(desired) == ON_START && synced => return Action::Nothing,
        (Some(desired), None) => return Action::Create(desired.clone()),
        (desired, Some(current)) => (desired, current),
    };
    let managed = sync_type(current);
    if (managed != ON_START && managed != CONTINUOUS)
        || (managed == ON_START && (!at_start || synced))
    {
        return Action::Nothing;
    }
    let Some(desired) = desired else {
        return Action::Delete {
            uid: current["metadata"]["uid"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        };
    };
    if spec_matches(&current["spec"], &desired["spec"]) {
        return Action::Nothing;
    }
    let mut updated = current.clone();
    updated["spec"] = desired["spec"].clone();
    Action::Update(updated)
}

fn spec_matches(current: &Value, desired: &Value) -> bool {
    let empty = serde_json::Map::new();
    let current = current.as_object().unwrap_or(&empty);
    let desired = desired.as_object().unwrap_or(&empty);
    let set = |v: &&Value| !matches!(v, Value::Null | Value::Bool(false)) && v.as_str() != Some("");
    current
        .keys()
        .chain(desired.keys())
        .all(|key| current.get(key).filter(set) == desired.get(key).filter(set))
}

/// Which names were brought in line, and which existed at the start.
#[derive(Default)]
pub struct Progress {
    synced: HashSet<String>,
    at_start: Option<HashSet<String>>,
}

/// Brings the stored APIServices in line with `desired`. `current` holds every stored
/// APIService by name. Conflicts are left to the next round, which sees the newer object.
pub async fn sync(
    registry: &Registry,
    desired: &BTreeMap<String, Value>,
    current: &BTreeMap<String, Value>,
    progress: &mut Progress,
) -> Result<(), Status> {
    let user = system_user(USER);
    let scope = ResourceScope::all(API_SERVICES.clone());
    let at_start = progress
        .at_start
        .get_or_insert_with(|| current.keys().cloned().collect());
    let names: BTreeSet<&String> = desired.keys().chain(current.keys()).collect();
    for name in names {
        let action = decide(
            desired.get(name),
            current.get(name),
            progress.synced.contains(name),
            at_start.contains(name),
        );
        let result = match action {
            Action::Nothing => Ok(()),
            Action::Create(object) => registry
                .create(
                    &user,
                    &scope,
                    object.to_string().as_bytes(),
                    &WriteOptions::default(),
                )
                .await
                .map(drop)
                .or_else(|status| {
                    if status.is_already_exists() {
                        Ok(())
                    } else {
                        Err(status)
                    }
                }),
            Action::Update(object) => registry
                .update(
                    &user,
                    &scope.object(name.as_str()),
                    object.to_string().as_bytes(),
                    &WriteOptions::default(),
                )
                .await
                .map(drop)
                .or_else(ignore_races),
            Action::Delete { uid } => {
                let options = DeleteOptions {
                    preconditions: Preconditions {
                        uid: Some(uid),
                        ..Preconditions::default()
                    },
                    ..DeleteOptions::default()
                };
                registry
                    .delete(&user, &scope.object(name.as_str()), &options)
                    .await
                    .map(drop)
                    .or_else(ignore_races)
            }
        };
        result?;
        progress.synced.insert(name.clone());
    }
    progress
        .synced
        .retain(|name| desired.contains_key(name) || current.contains_key(name));
    Ok(())
}

fn ignore_races(status: Status) -> Result<(), Status> {
    if status.code == 404 || status.code == 409 {
        Ok(())
    } else {
        Err(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(sync: Option<&str>, version_priority: i64) -> Value {
        let mut object = json!({
            "metadata": {"name": "v1.apps", "uid": "u1"},
            "spec": {"group": "apps", "version": "v1", "groupPriorityMinimum": 17800,
                "versionPriority": version_priority},
        });
        if let Some(sync) = sync {
            object["metadata"]["labels"] = json!({AUTOMANAGED_LABEL: sync});
        }
        object
    }

    #[test]
    fn served_group_versions_become_local_apiservices() {
        let desired =
            desired([("", "v1"), ("apps", "v1"), ("stable.example.com", "v2")].into_iter());
        assert_eq!(
            desired.keys().collect::<Vec<_>>(),
            ["v1.", "v1.apps", "v2.stable.example.com"]
        );
        assert_eq!(
            desired["v1."]["spec"],
            json!({"group": "", "version": "v1", "groupPriorityMinimum": 18000, "versionPriority": 1})
        );
        assert_eq!(sync_type(&desired["v1.apps"]), "onstart");
        let custom = &desired["v2.stable.example.com"];
        assert_eq!(sync_type(custom), "true");
        assert_eq!(custom["spec"]["groupPriorityMinimum"], 1000);
        assert_eq!(custom["spec"]["versionPriority"], 100);
    }

    #[test]
    fn decisions_follow_the_automanaged_label() {
        let on_start = object(Some("onstart"), 15);
        let continuous = object(Some("true"), 15);
        let drifted = |sync| object(sync, 1);

        assert_eq!(decide(None, None, false, false), Action::Nothing);
        assert_eq!(
            decide(Some(&on_start), None, false, false),
            Action::Create(on_start.clone())
        );
        // Synced once, an on-start APIService is its editors' business, even deleted.
        assert_eq!(decide(Some(&on_start), None, true, false), Action::Nothing);
        assert_eq!(
            decide(Some(&on_start), Some(&drifted(Some("onstart"))), true, true),
            Action::Nothing
        );
        assert_eq!(
            decide(
                Some(&on_start),
                Some(&drifted(Some("onstart"))),
                false,
                true
            ),
            Action::Update(on_start.clone())
        );
        assert_eq!(
            decide(Some(&on_start), Some(&drifted(None)), false, true),
            Action::Nothing
        );
        assert_eq!(
            decide(Some(&continuous), Some(&drifted(Some("true"))), true, true),
            Action::Update(continuous.clone())
        );
        assert_eq!(
            decide(Some(&continuous), Some(&continuous), true, true),
            Action::Nothing
        );
        // A group-version that is no longer served goes, unless someone took it over.
        assert_eq!(
            decide(None, Some(&continuous), true, true),
            Action::Delete {
                uid: "u1".to_owned()
            }
        );
        assert_eq!(
            decide(None, Some(&on_start), false, true),
            Action::Delete {
                uid: "u1".to_owned()
            }
        );
        assert_eq!(decide(None, Some(&on_start), false, false), Action::Nothing);
        assert_eq!(
            decide(None, Some(&drifted(None)), false, true),
            Action::Nothing
        );
    }
}
