use serde_json::{Value, json};
use v8s_metrics::{Format, Sample, parse, render};

use super::*;
use crate::endpoints::ENDPOINTS;
use crate::endpointslice::tests::{Cluster, drain, service};
use crate::framework::testing::Harness;

fn custom(subsets: &Value) -> Value {
    json!({
        "apiVersion": "v1", "kind": "Endpoints",
        "metadata": {
            "name": "manual", "namespace": "ns", "uid": "ep-uid",
            "labels": {"team": "a"},
            "annotations": {
                "note": "kept",
                "kubectl.kubernetes.io/last-applied-configuration": "{}",
                "endpoints.kubernetes.io/last-change-trigger-time": "2026-01-01T00:00:00Z",
            },
        },
        "subsets": subsets,
    })
}

fn typed(body: &Value) -> Endpoints {
    serde_json::from_value(body.clone()).unwrap()
}

fn two_subsets() -> Value {
    json!([
        {
            "addresses": [{"ip": "10.9.0.1", "hostname": "one", "nodeName": "node-1"}, {"ip": "fd00::1"}],
            "notReadyAddresses": [{"ip": "10.9.0.2"}],
            "ports": [{"name": "http", "port": 80, "protocol": "TCP"}],
        },
        {
            "addresses": [{"ip": "10.9.0.3"}],
            "ports": [{"name": "dns", "port": 53, "protocol": "UDP"}],
        },
    ])
}

/// A slice as (address type, port numbers, addresses with their readiness).
type Summary = (String, Vec<i32>, Vec<(String, bool)>);

fn summary(slices: &[EndpointSlice]) -> Vec<Summary> {
    let mut summary: Vec<_> = slices
        .iter()
        .map(|s| {
            (
                s.address_type.clone(),
                s.ports.iter().flatten().map(|p| p.port.unwrap()).collect(),
                s.endpoints
                    .iter()
                    .flatten()
                    .map(|e| {
                        (
                            e.addresses[0].clone(),
                            e.conditions.as_ref().unwrap().ready.unwrap(),
                        )
                    })
                    .collect(),
            )
        })
        .collect();
    summary.sort();
    summary
}

fn named(mut slices: Vec<EndpointSlice>) -> Vec<EndpointSlice> {
    for (index, slice) in slices.iter_mut().enumerate() {
        if slice.metadata.name.is_none() {
            slice.metadata.name = Some(format!("manual-{index}"));
        }
    }
    slices
}

#[test]
fn each_address_type_and_port_set_gets_a_slice() {
    let endpoints = typed(&custom(&two_subsets()));
    let plan = mirror(&endpoints, &[], MAX_ENDPOINTS_PER_SUBSET);
    assert!(plan.update.is_empty() && plan.delete.is_empty());
    assert_eq!(
        summary(&plan.create),
        [
            (
                "IPv4".to_owned(),
                vec![53],
                vec![("10.9.0.3".to_owned(), true)]
            ),
            (
                "IPv4".to_owned(),
                vec![80],
                vec![
                    ("10.9.0.1".to_owned(), true),
                    ("10.9.0.2".to_owned(), false)
                ]
            ),
            (
                "IPv6".to_owned(),
                vec![80],
                vec![("fd00::1".to_owned(), true)]
            ),
        ]
    );
    let slice = plan
        .create
        .iter()
        .find(|s| s.address_type == "IPv4" && s.endpoints.as_ref().unwrap().len() == 2)
        .unwrap();
    let labels = slice.metadata.labels.as_ref().unwrap();
    assert_eq!(labels[LABEL_SERVICE_NAME], "manual");
    assert_eq!(
        labels[LABEL_MANAGED_BY],
        "endpointslicemirroring-controller.k8s.io"
    );
    assert_eq!(labels["team"], "a");
    assert_eq!(
        slice.metadata.annotations,
        Some(BTreeMap::from([("note".to_owned(), "kept".to_owned())]))
    );
    let owner = &slice.metadata.owner_references.as_ref().unwrap()[0];
    assert_eq!(
        (owner.kind.as_str(), owner.uid.as_str()),
        ("Endpoints", "ep-uid")
    );
    assert_eq!(slice.metadata.generate_name.as_deref(), Some("manual-"));
    let first = &slice.endpoints.as_ref().unwrap()[0];
    assert_eq!(first.hostname.as_deref(), Some("one"));
    assert_eq!(first.node_name.as_deref(), Some("node-1"));

    let unchanged = Measured {
        endpoints: 4,
        slices: 3,
        desired_slices: 3,
        ..Measured::default()
    };
    assert_eq!(
        plan.measured,
        Measured {
            added: 4,
            ..unchanged.clone()
        }
    );

    let slices = named(plan.create);
    assert_eq!(
        mirror(&endpoints, &slices, MAX_ENDPOINTS_PER_SUBSET),
        Plan {
            measured: unchanged,
            ..Plan::default()
        }
    );
}

#[test]
fn changes_update_the_slice_in_place_and_stale_slices_go() {
    let endpoints = typed(&custom(&two_subsets()));
    let slices = named(mirror(&endpoints, &[], MAX_ENDPOINTS_PER_SUBSET).create);

    // An address becomes ready; the dns subset disappears; the IPv6 address too.
    let changed = typed(&custom(&json!([{
        "addresses": [{"ip": "10.9.0.1", "hostname": "one", "nodeName": "node-1"}, {"ip": "10.9.0.2"}],
        "ports": [{"name": "http", "port": 80, "protocol": "TCP"}],
    }])));
    let plan = mirror(&changed, &slices, MAX_ENDPOINTS_PER_SUBSET);
    assert!(plan.create.is_empty());
    assert_eq!(
        summary(&plan.update),
        [(
            "IPv4".to_owned(),
            vec![80],
            vec![("10.9.0.1".to_owned(), true), ("10.9.0.2".to_owned(), true)]
        )]
    );
    assert_eq!(plan.delete.len(), 2);
    // Endpoints of ports that are gone altogether do not count as removed.
    assert_eq!(plan.updated, 1);
    assert_eq!(
        plan.measured,
        Measured {
            removed: 1,
            endpoints: 2,
            slices: 1,
            desired_slices: 1,
            ..Measured::default()
        }
    );

    // Changed ports reuse the name of the slice that would otherwise be deleted.
    let moved = typed(&custom(&json!([{
        "addresses": [{"ip": "10.9.0.3"}],
        "ports": [{"name": "dns", "port": 5353, "protocol": "UDP"}],
    }])));
    let only_dns: Vec<_> = slices
        .iter()
        .filter(|s| s.ports.as_ref().unwrap()[0].port == Some(53))
        .cloned()
        .collect();
    let plan = mirror(&moved, &only_dns, MAX_ENDPOINTS_PER_SUBSET);
    assert!(plan.create.is_empty() && plan.delete.is_empty());
    assert_eq!(plan.update[0].metadata.name, only_dns[0].metadata.name);
    assert_eq!(plan.update[0].ports.as_ref().unwrap()[0].port, Some(5353));
}

#[test]
fn labels_annotations_and_a_replaced_owner_force_an_update() {
    let endpoints = typed(&custom(&two_subsets()));
    let slices = named(mirror(&endpoints, &[], MAX_ENDPOINTS_PER_SUBSET).create);
    let mut relabelled = custom(&two_subsets());
    relabelled["metadata"]["labels"]["team"] = json!("b");
    assert_eq!(mirror(&typed(&relabelled), &slices, 1000).update.len(), 3);
    let mut annotated = custom(&two_subsets());
    annotated["metadata"]["annotations"]["note"] = json!("changed");
    assert_eq!(mirror(&typed(&annotated), &slices, 1000).update.len(), 3);
    let mut recreated = custom(&two_subsets());
    recreated["metadata"]["uid"] = json!("new-uid");
    let plan = mirror(&typed(&recreated), &slices, 1000);
    assert_eq!(plan.update.len(), 3);
    assert_eq!(
        plan.update[0].metadata.owner_references.as_ref().unwrap()[0].uid,
        "new-uid"
    );
}

#[test]
fn invalid_and_surplus_addresses_are_counted_not_mirrored() {
    let endpoints = typed(&custom(&json!([{
        "addresses": [{"ip": "10.9.0.1"}, {"ip": "not-an-ip"}, {"ip": "10.9.0.2"}, {"ip": "10.9.0.3"}],
        "ports": [{"port": 80}],
    }])));
    let plan = mirror(&endpoints, &[], MAX_ENDPOINTS_PER_SUBSET);
    assert_eq!((plan.invalid, plan.skipped), (1, 1));
    assert_eq!(plan.create[0].endpoints.as_ref().unwrap().len(), 3);
    let plan = mirror(&endpoints, &[], 2);
    assert_eq!((plan.invalid, plan.skipped), (0, 2));
    assert_eq!(plan.create[0].endpoints.as_ref().unwrap().len(), 2);
    // Ports without a protocol are TCP.
    assert_eq!(
        plan.create[0].ports.as_ref().unwrap()[0]
            .protocol
            .as_deref(),
        Some("TCP")
    );
}

fn controller(cluster: &Cluster) -> Arc<EndpointSliceMirroringController> {
    EndpointSliceMirroringController::new(&cluster.ctx)
}

fn unowned(mut body: Value) -> Value {
    body["metadata"].as_object_mut().unwrap().remove("uid");
    body
}

#[tokio::test(start_paused = true)]
async fn custom_endpoints_of_a_selectorless_service_are_mirrored() {
    let cluster = Cluster::new();
    cluster
        .create(
            SERVICES.clone(),
            service("manual", json!({"ports": [{"port": 80}]})),
        )
        .await;
    cluster
        .create(ENDPOINTS, unowned(custom(&two_subsets())))
        .await;
    let controller = controller(&cluster);
    cluster.refresh_all().await;
    assert_eq!(drain(controller.queue()).await, ["ns/manual"]);

    let key = ObjectKey::new("ns", "manual");
    controller.sync_endpoints(&key).await.unwrap();
    assert!(
        controller.sync_endpoints(&key).await.is_err(),
        "the cache is behind"
    );
    let slices = cluster.slices_of("manual").await;
    assert_eq!(slices.len(), 3);
    cluster.refresh_all().await;
    let revision = cluster.client.revision();
    controller.sync_endpoints(&key).await.unwrap();
    assert_eq!(cluster.client.revision(), revision);
    assert!(drain(controller.queue()).await.is_empty());

    // Opting out removes the mirror.
    cluster
        .patch(
            ENDPOINTS,
            "ns",
            "manual",
            json!({"metadata": {"labels": {LABEL_SKIP_MIRROR: "true"}}}),
        )
        .await;
    cluster.refresh(ENDPOINTS).await;
    assert_eq!(drain(controller.queue()).await, ["ns/manual"]);
    controller.sync_endpoints(&key).await.unwrap();
    assert!(cluster.slices_of("manual").await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn mirroring_is_measured() {
    let cluster = Cluster::new();
    cluster
        .create(SERVICES.clone(), service("manual", json!({})))
        .await;
    cluster
        .create(ENDPOINTS, unowned(custom(&two_subsets())))
        .await;
    let controller = controller(&cluster);
    cluster.refresh_all().await;
    controller
        .sync(&ObjectKey::new("ns", "manual"))
        .await
        .unwrap();

    let text = render(Format::Text, &[&metrics::METRICS]);
    let samples: Vec<Sample<'_>> = parse(&text).map(Result::unwrap).collect();
    let value = |name: &str| {
        let name = format!("endpoint_slice_mirroring_controller_{name}");
        let sample = samples.iter().find(|sample| sample.name == name);
        sample.map(|sample| sample.value)
    };
    for gauge in [
        "endpoints_desired",
        "num_endpoint_slices",
        "desired_endpoint_slices",
    ] {
        assert!(value(gauge).is_some(), "{gauge}");
    }
    for counted in [
        "endpoints_added_per_sync_count",
        "endpoints_added_per_sync_sum",
        "endpoints_updated_per_sync_count",
        "endpoints_removed_per_sync_count",
        "addresses_skipped_per_sync_count",
        "endpoints_sync_duration_count",
        "changes",
    ] {
        assert!(value(counted).is_some_and(|v| v >= 1.0), "{counted}");
    }
}

#[tokio::test(start_paused = true)]
async fn updating_a_slice_keeps_what_the_type_does_not_know() {
    let cluster = Cluster::new();
    cluster
        .create(SERVICES.clone(), service("manual", json!({})))
        .await;
    let subset = |ip: &str| {
        json!([{
            "addresses": [{"ip": ip}],
            "ports": [{"name": "http", "port": 80, "protocol": "TCP"}],
        }])
    };
    cluster
        .create(ENDPOINTS, unowned(custom(&subset("10.9.0.1"))))
        .await;
    let controller = controller(&cluster);
    cluster.refresh_all().await;
    let key = ObjectKey::new("ns", "manual");
    controller.sync_endpoints(&key).await.unwrap();
    cluster.refresh_all().await;
    let slices = cluster.slices_of("manual").await;
    let name = slices[0].metadata.name.as_deref().unwrap();
    let future = json!({"future": {"a": 1}});
    cluster.patch(ENDPOINT_SLICES, "ns", name, future).await;
    let moved = json!({"subsets": subset("10.9.0.2")});
    cluster.patch(ENDPOINTS, "ns", "manual", moved).await;
    cluster.refresh_all().await;

    controller.sync_endpoints(&key).await.unwrap();
    let slice = cluster.raw(ENDPOINT_SLICES, "ns", name).await;
    assert_eq!(slice["endpoints"][0]["addresses"], json!(["10.9.0.2"]));
    assert_eq!(slice["future"], json!({"a": 1}));
}

#[tokio::test(start_paused = true)]
async fn nothing_is_mirrored_without_a_service_or_for_one_with_a_selector() {
    let cluster = Cluster::new();
    cluster
        .create(ENDPOINTS, unowned(custom(&two_subsets())))
        .await;
    let controller = controller(&cluster);
    cluster.refresh_all().await;
    let key = ObjectKey::new("ns", "manual");
    controller.sync_endpoints(&key).await.unwrap();
    assert!(cluster.slices_of("manual").await.is_empty());

    cluster
        .create(SERVICES.clone(), service("manual", json!({})))
        .await;
    cluster.refresh_all().await;
    controller.sync_endpoints(&key).await.unwrap();
    assert_eq!(cluster.slices_of("manual").await.len(), 3);
    cluster.refresh_all().await;
    drain(controller.queue()).await;

    // The Service gaining a selector hands its endpoints to the other controllers.
    cluster
        .patch(
            SERVICES.clone(),
            "ns",
            "manual",
            json!({"spec": {"selector": {"app": "web"}}}),
        )
        .await;
    cluster.refresh_all().await;
    assert_eq!(drain(controller.queue()).await, ["ns/manual"]);
    controller.sync_endpoints(&key).await.unwrap();
    assert!(cluster.slices_of("manual").await.is_empty());
}

#[tokio::test]
async fn leader_election_records_and_opted_out_endpoints_are_ignored() {
    let cluster = Cluster::new();
    let controller = controller(&cluster);
    let mut lock = unowned(custom(&json!([])));
    lock["metadata"]["annotations"][LEADER_ANNOTATION] = json!("{}");
    let mut skipped = unowned(custom(&json!([])));
    skipped["metadata"]["name"] = json!("skipped");
    skipped["metadata"]["labels"][LABEL_SKIP_MIRROR] = json!("true");
    cluster.create(ENDPOINTS, lock).await;
    cluster.create(ENDPOINTS, skipped).await;
    cluster.refresh(ENDPOINTS).await;
    assert!(controller.queue().is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_running_controller_mirrors_and_reports_what_it_skips() {
    let mut h = Harness::new();
    h.start(EndpointSliceMirroringController::new(&h.ctx));
    h.create(&SERVICES, "ns", &service("manual", json!({})))
        .await;
    let endpoints = unowned(custom(&json!([{
        "addresses": [{"ip": "10.9.0.1"}, {"ip": "not-an-ip"}],
        "ports": [{"port": 80}],
    }])));
    h.create(&ENDPOINTS, "ns", &endpoints).await;
    h.settle().await;
    let slices: Vec<EndpointSlice> = h.list_as(&ENDPOINT_SLICES, "ns").await;
    assert_eq!(summary(&slices).len(), 1);
    assert_eq!(slices[0].endpoints.as_ref().unwrap().len(), 1);
    let events = h.events().await;
    assert_eq!(
        events[0],
        (
            "InvalidIPAddress".to_owned(),
            "Skipped 1 invalid IP addresses when mirroring to EndpointSlices".to_owned()
        )
    );

    h.delete(&SERVICES, "ns", "manual").await;
    h.settle().await;
    assert!(h.list(&ENDPOINT_SLICES, "ns").await.is_empty());
    h.stop().await;
}
