use std::collections::{BTreeMap, BTreeSet};

use v8s_api::meta::validation::is_dns1123_subdomain;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{
    child_mut, existing_mut, field, int, list, opt_string, remove, string, strings,
};
use super::apimachinery::{immutable, nonnegative, qualified_name};
use super::features::CSI_VOLUME_HEALTH;
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy};

const NODE_ID_MAX_LENGTH: usize = 256;
const MAX_HEALTH_CONDITIONS: usize = 16;
const HEALTH_STATUSES: [&str; 4] = ["Degraded", "Healthy", "Unknown", "Unreachable"];
const ACCESS_MODES: [&str; 4] = [
    "ReadOnlyMany",
    "ReadWriteMany",
    "ReadWriteOnce",
    "ReadWriteOncePod",
];
const VOLUME_MODES: [&str; 2] = ["Filesystem", "Block"];

pub struct CsiNode;

fn spec(object: &Value) -> &Value {
    field(object, "spec").unwrap_or(&Value::Null)
}

pub(super) fn driver_name(name: &str, path: &Path) -> ErrorList {
    if name.is_empty() {
        return Error::required(path, "").into();
    }
    let mut errors = ErrorList::new();
    if name.len() > 63 {
        errors.push(Error::too_long(path, 63));
    }
    for message in is_dns1123_subdomain(&name.to_lowercase()) {
        errors.push(Error::invalid(path, name, message));
    }
    errors
}

fn validate_spec(spec: &Value) -> ErrorList {
    let path = Path::new("spec");
    let mut errors = ErrorList::new();
    let mut names = BTreeSet::new();
    let mut node_ids = BTreeMap::new();
    for (i, driver) in list(spec, "drivers").iter().enumerate() {
        let at = path.child("drivers").index(i);
        let name = string(driver, "name");
        errors.append(driver_name(name, &at.child("name")));
        let node_id = string(driver, "nodeID");
        if node_id.is_empty() {
            errors.push(Error::required(&at.child("nodeID"), ""));
        }
        if node_id.len() > NODE_ID_MAX_LENGTH {
            errors.push(Error::invalid(
                &at.child("nodeID"),
                node_id,
                format!("must be {NODE_ID_MAX_LENGTH} characters or less"),
            ));
        }
        if let Some(count) = field(driver, "allocatable").and_then(|a| int(a, "count")) {
            errors.append(nonnegative(count, &at.child("allocatable").child("count")));
        }
        if !names.insert(name) {
            errors.push(Error::duplicate(&at.child("name"), name));
        }
        node_ids.insert(name, node_id);
        let mut keys = BTreeSet::new();
        for key in strings(driver, "topologyKeys") {
            if key.is_empty() {
                errors.push(Error::required(&at, ""));
            }
            if !keys.insert(key) {
                errors.push(Error::duplicate(&at, key));
            }
            errors.append(qualified_name(key, &at));
        }
    }
    for (i, registration) in list(spec, "driverRegistrations").iter().enumerate() {
        let node_id = string(registration, "nodeID");
        if node_id.is_empty() {
            continue;
        }
        if node_ids
            .get(string(registration, "name"))
            .is_some_and(|expected| *expected != node_id)
        {
            errors.push(Error::invalid(
                &path.child("driverRegistrations").index(i).child("nodeID"),
                node_id,
                "must match the nodeID of the drivers entry with the same name",
            ));
        }
    }
    errors
}

fn validate_status(object: &Value) -> ErrorList {
    let path = Path::new("status").child("storageHealth");
    let mut errors = ErrorList::new();
    let mut seen = BTreeSet::new();
    let status = field(object, "status").unwrap_or(&Value::Null);
    for (i, health) in list(status, "storageHealth").iter().enumerate() {
        let at = path.index(i);
        let name = string(health, "name");
        if !seen.insert(name) {
            errors.push(Error::duplicate(&at, name));
        }
        errors.append(driver_name(name, &at.child("name")));
        let entries = list(health, "healthConditions");
        if entries.len() > MAX_HEALTH_CONDITIONS {
            errors.push(Error::too_many(
                &at.child("healthConditions"),
                entries.len(),
                MAX_HEALTH_CONDITIONS,
            ));
            continue;
        }
        for (j, condition) in entries.iter().enumerate() {
            let at = at.child("healthConditions").index(j);
            let state = string(condition, "status");
            if state.is_empty() {
                errors.push(Error::required(&at.child("status"), ""));
            } else if !HEALTH_STATUSES.contains(&state) {
                errors.push(Error::not_supported(
                    &at.child("status"),
                    state,
                    &HEALTH_STATUSES,
                ));
            }
            let reason = string(condition, "reason");
            if reason.is_empty() {
                errors.push(Error::required(&at.child("reason"), ""));
            } else if reason.len() > 256 {
                errors.push(Error::too_long(&at.child("reason"), 256));
            }
            if string(condition, "message").len() > 1024 {
                errors.push(Error::too_long(&at.child("message"), 1024));
            }
            if let Some(mode) = opt_string(condition, "accessMode")
                && !ACCESS_MODES.contains(&mode)
            {
                errors.push(Error::not_supported(
                    &at.child("accessMode"),
                    mode,
                    &ACCESS_MODES,
                ));
            }
            if let Some(mode) = opt_string(condition, "volumeMode")
                && !VOLUME_MODES.contains(&mode)
            {
                errors.push(Error::not_supported(
                    &at.child("volumeMode"),
                    mode,
                    &VOLUME_MODES,
                ));
            }
        }
    }
    errors
}

/// A driver without the one member that may change.
fn fixed(driver: &Value) -> Value {
    let mut driver = driver.clone();
    remove(&mut driver, "allocatable");
    driver
}

impl Strategy for CsiNode {
    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 3] = [
            NAME_COLUMN,
            Column::new(
                "Drivers",
                "integer",
                "Drivers indicates the number of CSI drivers registered on the node",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let spec = object.get("spec").unwrap_or(&Value::Null);
        vec![list(spec, "drivers").len().into()]
    }

    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        remove(object, "status");
        if let Some(spec) = child_mut(object, "spec") {
            remove(spec, "driverRegistrations");
        }
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, old: &Value) {
        if !CSI_VOLUME_HEALTH
            && field(old, "status").is_none_or(|s| list(s, "storageHealth").is_empty())
            && let Some(status) = existing_mut(object, "status")
        {
            remove(status, "storageHealth");
        }
        if list(spec(old), "driverRegistrations").is_empty()
            && let Some(spec) = child_mut(object, "spec")
        {
            remove(spec, "driverRegistrations");
        }
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_spec(spec(object))
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        if ctx.subresource == Some("status") {
            return validate_status(object);
        }
        let mut errors = validate_spec(spec(object));
        let path = Path::new("spec").child("drivers");
        for before in list(spec(old), "drivers") {
            for after in list(spec(object), "drivers") {
                if string(before, "name") == string(after, "name") {
                    errors.append(immutable(Some(&fixed(after)), Some(&fixed(before)), &path));
                }
            }
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::fixture::Fixture;
    use super::*;

    fn node(drivers: Value) -> Value {
        let mut spec = json!({});
        spec["drivers"] = drivers;
        spec
    }

    fn texts(spec: &Value) -> Vec<String> {
        validate_spec(spec)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn drivers_as_upstream() {
        let driver = json!({
            "name": "io.kubernetes.storage.csi.driver",
            "nodeID": "foo1",
            "topologyKeys": ["company.com/zone1", "company.com/zone2"],
            "allocatable": {"count": 10},
        });
        assert_eq!(texts(&node(json!([driver]))), [""; 0]);
        assert_eq!(
            texts(&node(json!([driver, driver]))),
            ["spec.drivers[1].name: Duplicate value: \"io.kubernetes.storage.csi.driver\""]
        );
        let mut negative = driver.clone();
        negative["allocatable"]["count"] = (-1).into();
        assert_eq!(
            texts(&node(json!([negative]))),
            [
                "spec.drivers[0].allocatable.count: Invalid value: -1: must be greater than or \
              equal to 0"
            ]
        );
        let mut nameless = driver.clone();
        nameless["nodeID"] = "".into();
        assert_eq!(
            texts(&node(json!([nameless]))),
            ["spec.drivers[0].nodeID: Required value"]
        );
        let mut keys = driver.clone();
        keys["topologyKeys"] = json!(["company.com/zone1", "company.com/zone1"]);
        assert_eq!(
            texts(&node(json!([keys]))),
            ["spec.drivers[0]: Duplicate value: \"company.com/zone1\""]
        );
    }

    #[test]
    fn storage_health_as_upstream() {
        let status = |conditions: Value| {
            let mut object = json!({"status": {"storageHealth": [{"name": "driver.example"}]}});
            object["status"]["storageHealth"][0]["healthConditions"] = conditions;
            validate_status(&object)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            status(json!([{"status": "Healthy", "reason": "AllGood"}])),
            [""; 0]
        );
        assert_eq!(
            status(json!([{"status": "Fine", "reason": "AllGood"}])),
            [
                "status.storageHealth[0].healthConditions[0].status: Unsupported value: \"Fine\": \
              supported values: \"Degraded\", \"Healthy\", \"Unknown\", \"Unreachable\""
            ]
        );
        assert_eq!(
            status(json!([{"status": "Healthy"}])),
            ["status.storageHealth[0].healthConditions[0].reason: Required value"]
        );
    }

    #[tokio::test]
    async fn storage_health_is_not_stored() {
        let f = Fixture::new("storage.k8s.io", "csinodes").await;
        let mut stored = f
            .create(json!({
                "apiVersion": "storage.k8s.io/v1",
                "kind": "CSINode",
                "metadata": {"name": "n"},
                "spec": {"drivers": []},
            }))
            .await
            .unwrap();
        stored["status"] = json!({"storageHealth": [{
            "name": "driver.example",
            "healthConditions": [{"status": "Healthy", "reason": "AllGood"}],
        }]});
        let updated = f.update(Some("status"), &stored).await.unwrap();
        assert_eq!(updated.pointer("/status/storageHealth"), None);
    }
}
