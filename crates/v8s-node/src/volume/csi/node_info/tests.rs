use serde_json::json;

use super::*;

fn info(node_id: &str, topology: &[(&str, &str)], max_volumes: i64) -> NodeInfo {
    NodeInfo {
        node_id: node_id.to_owned(),
        max_volumes,
        topology: topology
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect(),
    }
}

fn node(annotation: Option<&str>, labels: Value) -> Value {
    let mut node = json!({"metadata": {"name": "node1"}});
    node["metadata"]["labels"] = labels;
    if let Some(annotation) = annotation {
        node["metadata"]["annotations"] = json!({NODE_ID_ANNOTATION: annotation});
    }
    node
}

fn annotation(node: &Value) -> Option<&str> {
    node.pointer("/metadata/annotations")?
        .get(NODE_ID_ANNOTATION)?
        .as_str()
}

#[test]
fn node_ids_are_kept_per_driver_in_one_annotation() {
    let cases = [
        (
            "empty node",
            None,
            r#"{"com.example.csi.driver1":"id1"}"#,
            true,
        ),
        (
            "same id again",
            Some(r#"{"com.example.csi.driver1":"id1"}"#),
            r#"{"com.example.csi.driver1":"id1"}"#,
            false,
        ),
        (
            "another id",
            Some(r#"{"com.example.csi.driver1":"old"}"#),
            r#"{"com.example.csi.driver1":"id1"}"#,
            true,
        ),
        (
            "next to another driver",
            Some(r#"{"net.example.storage.other":"other"}"#),
            r#"{"com.example.csi.driver1":"id1","net.example.storage.other":"other"}"#,
            true,
        ),
        (
            "an empty annotation",
            Some(""),
            r#"{"com.example.csi.driver1":"id1"}"#,
            true,
        ),
    ];
    for (name, before, expected, expect_change) in cases {
        let mut object = node(before, json!({}));
        let changed = set_node_id(&mut object, "com.example.csi.driver1", "id1").unwrap();
        assert_eq!(changed, expect_change, "{name}");
        assert_eq!(annotation(&object), Some(expected), "{name}");
    }
    let mut broken = node(Some("not json"), json!({}));
    assert!(set_node_id(&mut broken, "d", "id").is_err());
}

#[test]
fn removing_the_last_node_id_removes_the_annotation() {
    let mut object = node(
        Some(r#"{"com.example.csi.driver1":"id1","net.example.storage.other":"other"}"#),
        json!({}),
    );
    assert!(remove_node_id(&mut object, "com.example.csi.driver1").unwrap());
    assert_eq!(
        annotation(&object),
        Some(r#"{"net.example.storage.other":"other"}"#)
    );
    assert!(!remove_node_id(&mut object, "com.example.csi.driver1").unwrap());
    assert!(remove_node_id(&mut object, "net.example.storage.other").unwrap());
    assert_eq!(annotation(&object), None);
}

#[test]
fn topology_becomes_node_labels_unless_a_label_disagrees() {
    let topology = info("id1", &[("com.example.csi/zone", "zoneA")], 0).topology;

    let mut fresh = node(None, json!({}));
    assert!(set_topology_labels(&mut fresh, &topology).unwrap());
    assert_eq!(fresh["metadata"]["labels"]["com.example.csi/zone"], "zoneA");

    let mut same = node(
        None,
        json!({"com.example.csi/zone": "zoneA", "other": "kept"}),
    );
    assert!(!set_topology_labels(&mut same, &topology).unwrap());
    assert_eq!(same["metadata"]["labels"]["other"], "kept");

    let mut conflicting = node(None, json!({"com.example.csi/zone": "other"}));
    let error = set_topology_labels(&mut conflicting, &topology).unwrap_err();
    assert!(
        error.to_string().contains("topology value collision"),
        "{error}"
    );
    assert_eq!(
        conflicting["metadata"]["labels"]["com.example.csi/zone"],
        "other"
    );

    let mut unlabelled = json!({"metadata": {"name": "node1"}});
    assert!(set_topology_labels(&mut unlabelled, &topology).unwrap());
    assert!(!set_topology_labels(&mut unlabelled, &BTreeMap::new()).unwrap());
}

#[test]
fn a_driver_has_one_entry_in_the_csi_node() {
    let driver = "com.example.csi.driver1";
    let mut object = json!({"metadata": {"name": "node1"}, "spec": {"drivers": null}});

    assert!(install_driver(
        &mut object,
        driver,
        &info("id1", &[("zone", "a"), ("rack", "1")], 10)
    ));
    assert_eq!(
        object["spec"]["drivers"],
        json!([{"name": driver, "nodeID": "id1", "topologyKeys": ["rack", "zone"],
            "allocatable": {"count": 10}}])
    );
    assert!(!install_driver(
        &mut object,
        driver,
        &info("id1", &[("rack", "1"), ("zone", "b")], 10)
    ));

    assert!(install_driver(&mut object, "other", &info("x", &[], 0)));
    assert_eq!(
        object["spec"]["drivers"][1],
        json!({"name": "other", "nodeID": "x", "topologyKeys": []})
    );

    // A changed id, key set or limit replaces the entry.
    assert!(install_driver(
        &mut object,
        driver,
        &info("id2", &[("zone", "a")], 10)
    ));
    assert!(install_driver(
        &mut object,
        driver,
        &info("id2", &[("zone", "a")], 0)
    ));
    assert!(install_driver(
        &mut object,
        driver,
        &info("id2", &[("zone", "a")], i64::MAX)
    ));
    let drivers = object["spec"]["drivers"].as_array().unwrap();
    assert_eq!(drivers.len(), 2);
    assert_eq!(
        drivers[1],
        json!({"name": driver, "nodeID": "id2", "topologyKeys": ["zone"],
            "allocatable": {"count": i32::MAX}})
    );

    assert!(uninstall_driver(&mut object, driver));
    assert!(!uninstall_driver(&mut object, driver));
    assert_eq!(object["spec"]["drivers"].as_array().unwrap().len(), 1);
}

#[test]
fn a_csi_node_belongs_to_the_node_of_its_owner_reference() {
    let object = json!({"metadata": {"name": "node1", "ownerReferences": [
        {"apiVersion": "v1", "kind": "Node", "name": "node1", "uid": "uid-1"}]}});
    assert!(owned_by(&object, "node1", "uid-1"));
    assert!(!owned_by(&object, "node1", "uid-2"));
    assert!(!owned_by(
        &json!({"metadata": {"name": "node1"}}),
        "node1",
        "uid-1"
    ));
}
