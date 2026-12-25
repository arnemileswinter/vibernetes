//! What the cluster learns about the drivers of this node: the driver's node id and
//! topology on the Node object, and the driver's entry in the node's CSINode object.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};
use v8s_api::client::{Client, DeleteOptions};
use v8s_api::ident::ResourceRef;

use super::CsiError;
use super::client::NodeInfo;
use crate::api::{self, CSI_NODES, NODES};

const NODE_ID_ANNOTATION: &str = "csi.volume.kubernetes.io/nodeid";
/// Attempts of one read-modify-write before the conflict is reported.
const UPDATE_ATTEMPTS: u32 = 5;

fn object_map<'a>(object: &'a mut Value, path: &[&str]) -> Option<&'a mut Map<String, Value>> {
    let mut current = object;
    for key in path {
        let map = current.as_object_mut()?;
        current = map.entry(*key).or_insert_with(|| json!({}));
        if current.is_null() {
            *current = json!({});
        }
    }
    current.as_object_mut()
}

fn node_ids(node: &Value) -> Result<BTreeMap<String, String>, CsiError> {
    let value = node
        .pointer("/metadata/annotations")
        .and_then(|a| a.get(NODE_ID_ANNOTATION))
        .and_then(Value::as_str)
        .unwrap_or_default();
    if value.is_empty() {
        return Ok(BTreeMap::new());
    }
    serde_json::from_str::<Option<BTreeMap<String, String>>>(value)
        .map(Option::unwrap_or_default)
        .map_err(|error| {
            CsiError::NodeInfo(format!(
                "failed to parse node's {NODE_ID_ANNOTATION:?} annotation value ({value:?}) err={error}"
            ))
        })
}

fn write_node_ids(node: &mut Value, ids: &BTreeMap<String, String>) -> Result<(), CsiError> {
    let annotations = object_map(node, &["metadata", "annotations"])
        .ok_or_else(|| CsiError::NodeInfo("the Node object has no metadata".to_owned()))?;
    if ids.is_empty() {
        annotations.remove(NODE_ID_ANNOTATION);
    } else {
        let encoded =
            serde_json::to_string(ids).map_err(|error| CsiError::NodeInfo(error.to_string()))?;
        annotations.insert(NODE_ID_ANNOTATION.to_owned(), Value::String(encoded));
    }
    Ok(())
}

/// Records the driver's id of this node. Returns whether the Node changed.
fn set_node_id(node: &mut Value, driver: &str, node_id: &str) -> Result<bool, CsiError> {
    let mut ids = node_ids(node)?;
    if ids.get(driver).is_some_and(|id| id == node_id) {
        return Ok(false);
    }
    ids.insert(driver.to_owned(), node_id.to_owned());
    write_node_ids(node, &ids)?;
    Ok(true)
}

fn remove_node_id(node: &mut Value, driver: &str) -> Result<bool, CsiError> {
    let mut ids = node_ids(node)?;
    if ids.remove(driver).is_none() {
        return Ok(false);
    }
    write_node_ids(node, &ids)?;
    Ok(true)
}

/// Labels the node with the topology the driver reports. A label that exists with another
/// value is a conflict between drivers or with the administrator and is not overwritten.
fn set_topology_labels(
    node: &mut Value,
    topology: &BTreeMap<String, String>,
) -> Result<bool, CsiError> {
    if topology.is_empty() {
        return Ok(false);
    }
    let labels = object_map(node, &["metadata", "labels"])
        .ok_or_else(|| CsiError::NodeInfo("the Node object has no metadata".to_owned()))?;
    for (key, value) in topology {
        if let Some(current) = labels.get(key).and_then(Value::as_str)
            && current != value
        {
            return Err(CsiError::NodeInfo(format!(
                "detected topology value collision: driver reported {key:?}:{value:?} but existing label is {key:?}:{current:?}"
            )));
        }
    }
    let mut changed = false;
    for (key, value) in topology {
        changed |= labels.insert(key.clone(), json!(value)) != Some(json!(value));
    }
    Ok(changed)
}

fn drivers_mut(csi_node: &mut Value) -> Option<&mut Vec<Value>> {
    let spec = object_map(csi_node, &["spec"])?;
    let drivers = spec.entry("drivers").or_insert_with(|| json!([]));
    if drivers.is_null() {
        *drivers = json!([]);
    }
    drivers.as_array_mut()
}

/// Writes the driver's entry into the CSINode. Returns whether it changed.
fn install_driver(csi_node: &mut Value, driver: &str, info: &NodeInfo) -> bool {
    let keys: BTreeSet<&str> = info.topology.keys().map(String::as_str).collect();
    let limit = i32::try_from(info.max_volumes).unwrap_or(i32::MAX);
    let mut entry = json!({"name": driver, "nodeID": info.node_id, "topologyKeys": keys});
    if limit > 0 {
        entry["allocatable"] = json!({"count": limit});
    }
    let Some(drivers) = drivers_mut(csi_node) else {
        return false;
    };
    let same = drivers.iter().any(|existing| {
        let existing_keys: BTreeSet<&str> = existing["topologyKeys"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let existing_limit = existing
            .pointer("/allocatable/count")
            .and_then(Value::as_i64);
        existing["name"] == driver
            && existing["nodeID"] == info.node_id.as_str()
            && existing_keys == keys
            && existing_limit == (limit > 0).then_some(i64::from(limit))
    });
    if same {
        return false;
    }
    drivers.retain(|existing| existing["name"] != driver);
    drivers.push(entry);
    true
}

fn uninstall_driver(csi_node: &mut Value, driver: &str) -> bool {
    let Some(drivers) = drivers_mut(csi_node) else {
        return false;
    };
    let before = drivers.len();
    drivers.retain(|existing| existing["name"] != driver);
    drivers.len() != before
}

fn owned_by(csi_node: &Value, node_name: &str, node_uid: &str) -> bool {
    csi_node
        .pointer("/metadata/ownerReferences")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|owner| {
            owner["kind"] == "Node" && owner["name"] == node_name && owner["uid"] == node_uid
        })
}

async fn update_node(
    client: &dyn Client,
    node_name: &str,
    change: &(dyn Fn(&mut Value) -> Result<bool, CsiError> + Send + Sync),
) -> Result<(), CsiError> {
    let target = ResourceRef::cluster(NODES, node_name);
    let mut attempt = 0;
    loop {
        attempt += 1;
        let mut node: Value = client
            .get(&target)
            .await?
            .decode()
            .map_err(|error| CsiError::NodeInfo(error.to_string()))?;
        if !change(&mut node)? {
            return Ok(());
        }
        match api::update(client, &target, &node).await {
            Ok(_) => return Ok(()),
            Err(status) if status.is_conflict() && attempt < UPDATE_ATTEMPTS => {}
            Err(status) => return Err(status.into()),
        }
    }
}

/// The node's CSINode object, created when the node has none. One that belongs to an
/// earlier Node object of the same name is deleted.
async fn csi_node(client: &dyn Client, node_name: &str) -> Result<Value, CsiError> {
    let target = ResourceRef::cluster(CSI_NODES, node_name);
    let node_uid = client
        .get(&ResourceRef::cluster(NODES, node_name))
        .await?
        .meta
        .uid
        .to_string();
    match client.get(&target).await {
        Ok(existing) => {
            let existing: Value = existing
                .decode()
                .map_err(|error| CsiError::NodeInfo(error.to_string()))?;
            if owned_by(&existing, node_name, &node_uid) {
                return Ok(existing);
            }
            client.delete(&target, &DeleteOptions::default()).await?;
            Err(CsiError::NodeInfo(format!(
                "CSINode {node_name:?} was owned by a different node, deleted it"
            )))
        }
        Err(status) if status.is_not_found() => {
            let body = json!({
                "apiVersion": "storage.k8s.io/v1",
                "kind": "CSINode",
                "metadata": {
                    "name": node_name,
                    "ownerReferences": [
                        {"apiVersion": "v1", "kind": "Node", "name": node_name, "uid": node_uid},
                    ],
                },
                "spec": {"drivers": []},
            });
            let created = api::create(client, &target.scope(), &body).await?;
            created
                .decode()
                .map_err(|error| CsiError::NodeInfo(error.to_string()))
        }
        Err(status) => Err(status.into()),
    }
}

async fn update_csi_node(
    client: &dyn Client,
    node_name: &str,
    change: &(dyn Fn(&mut Value) -> bool + Send + Sync),
) -> Result<(), CsiError> {
    let target = ResourceRef::cluster(CSI_NODES, node_name);
    let mut attempt = 0;
    loop {
        attempt += 1;
        let mut object = csi_node(client, node_name).await?;
        if !change(&mut object) {
            return Ok(());
        }
        match api::update(client, &target, &object).await {
            Ok(_) => return Ok(()),
            Err(status) if status.is_conflict() && attempt < UPDATE_ATTEMPTS => {}
            Err(status) => return Err(status.into()),
        }
    }
}

/// Makes sure the node has a CSINode object, with or without drivers.
pub(super) async fn ensure_csi_node(client: &dyn Client, node_name: &str) -> Result<(), CsiError> {
    csi_node(client, node_name).await.map(|_| ())
}

pub(super) async fn install(
    client: &dyn Client,
    node_name: &str,
    driver: &str,
    info: &NodeInfo,
) -> Result<(), CsiError> {
    if info.node_id.is_empty() {
        return Err(CsiError::NodeInfo(
            "error adding CSI driver node info: driverNodeID must not be empty".to_owned(),
        ));
    }
    update_node(client, node_name, &|node| {
        let id = set_node_id(node, driver, &info.node_id)?;
        let labels = set_topology_labels(node, &info.topology)?;
        Ok(id || labels)
    })
    .await?;
    update(client, node_name, driver, info).await
}

/// Writes what the registered driver tells now into the CSINode.
pub(super) async fn update(
    client: &dyn Client,
    node_name: &str,
    driver: &str,
    info: &NodeInfo,
) -> Result<(), CsiError> {
    update_csi_node(client, node_name, &|object| {
        install_driver(object, driver, info)
    })
    .await
}

pub(super) async fn uninstall(
    client: &dyn Client,
    node_name: &str,
    driver: &str,
) -> Result<(), CsiError> {
    update_csi_node(client, node_name, &|object| {
        uninstall_driver(object, driver)
    })
    .await?;
    update_node(client, node_name, &|node| remove_node_id(node, driver)).await
}

#[cfg(test)]
mod tests;
