use serde_json::{Value, json};

use super::*;
use crate::endpointslice::tests::{Cluster, drain, endpoint_pod, pod, service, view};
use crate::framework::testing::Harness;

fn subset(ready: &[&str], not_ready: &[&str], ports: &[(&str, i32)]) -> EndpointSubset {
    let addresses = |ips: &[&str]| {
        some_if_filled(
            ips.iter()
                .map(|ip| EndpointAddress {
                    ip: (*ip).to_owned(),
                    ..EndpointAddress::default()
                })
                .collect(),
        )
    };
    EndpointSubset {
        addresses: addresses(ready),
        not_ready_addresses: addresses(not_ready),
        ports: some_if_filled(
            ports
                .iter()
                .map(|(name, port)| EndpointPort {
                    name: Some((*name).to_owned()).filter(|n| !n.is_empty()),
                    port: *port,
                    protocol: Some("TCP".to_owned()),
                    app_protocol: None,
                })
                .collect(),
        ),
    }
}

/// A subset as (ready IPs, not-ready IPs, port numbers).
type Shape = (Vec<String>, Vec<String>, Vec<i32>);

fn shape(subsets: &[EndpointSubset]) -> Vec<Shape> {
    let ips = |addresses: &Option<Vec<EndpointAddress>>| {
        addresses.iter().flatten().map(|a| a.ip.clone()).collect()
    };
    subsets
        .iter()
        .map(|s| {
            (
                ips(&s.addresses),
                ips(&s.not_ready_addresses),
                s.ports.iter().flatten().map(|p| p.port).collect(),
            )
        })
        .collect()
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn repacking_groups_ports_that_share_their_addresses() {
    let cases: Vec<(&str, Vec<EndpointSubset>, Vec<Shape>)> = vec![
        ("empty everything", vec![], vec![]),
        (
            "one ip, one port",
            vec![subset(&["1.2.3.4"], &[], &[("", 111)])],
            vec![(strings(&["1.2.3.4"]), vec![], vec![111])],
        ),
        (
            "a subset without ports",
            vec![subset(&["1.2.3.4"], &[], &[])],
            vec![(strings(&["1.2.3.4"]), vec![], vec![])],
        ),
        (
            "one ip, two ports, two subsets",
            vec![
                subset(&["1.2.3.4"], &[], &[("", 111)]),
                subset(&["1.2.3.4"], &[], &[("", 222)]),
            ],
            vec![(strings(&["1.2.3.4"]), vec![], vec![111, 222])],
        ),
        (
            "a duplicated address appears once",
            vec![subset(&["1.2.3.4", "1.2.3.4"], &[], &[("", 111)])],
            vec![(strings(&["1.2.3.4"]), vec![], vec![111])],
        ),
        (
            "two ips, one port, two subsets",
            vec![
                subset(&["1.2.3.5"], &[], &[("", 111)]),
                subset(&["1.2.3.4"], &[], &[("", 111)]),
            ],
            vec![(strings(&["1.2.3.4", "1.2.3.5"]), vec![], vec![111])],
        ),
        (
            "ready and not ready stay apart within the subset",
            vec![
                subset(&["1.2.3.4"], &[], &[("", 111)]),
                subset(&[], &["1.2.3.5"], &[("", 111)]),
            ],
            vec![(strings(&["1.2.3.4"]), strings(&["1.2.3.5"]), vec![111])],
        ),
        (
            "not ready anywhere means not ready",
            vec![
                subset(&["1.2.3.4"], &[], &[("", 111)]),
                subset(&[], &["1.2.3.4"], &[("", 111)]),
            ],
            vec![(vec![], strings(&["1.2.3.4"]), vec![111])],
        ),
        (
            "ports with different addresses stay in subsets of their own",
            vec![
                subset(&["1.2.3.4", "1.2.3.5"], &[], &[("", 111)]),
                subset(&["1.2.3.4"], &[], &[("", 222)]),
            ],
            vec![
                (strings(&["1.2.3.4"]), vec![], vec![222]),
                (strings(&["1.2.3.4", "1.2.3.5"]), vec![], vec![111]),
            ],
        ),
    ];
    for (name, input, expected) in cases {
        let packed = repack_subsets(&input);
        assert_eq!(shape(&packed), expected, "{name}");
        assert_eq!(
            repack_subsets(&packed),
            packed,
            "{name}: repacking is stable"
        );
    }
}

#[test]
fn addresses_of_different_pods_with_one_ip_are_both_kept() {
    let with_uid = |uid: &str| EndpointAddress {
        ip: "1.2.3.4".to_owned(),
        target_ref: Some(k8s_openapi::api::core::v1::ObjectReference {
            uid: Some(uid.to_owned()),
            ..Default::default()
        }),
        ..EndpointAddress::default()
    };
    let subsets = [EndpointSubset {
        addresses: Some(vec![with_uid("b"), with_uid("a")]),
        ..subset(&[], &[], &[("", 1)])
    }];
    let packed = repack_subsets(&subsets);
    let uids: Vec<_> = packed[0]
        .addresses
        .iter()
        .flatten()
        .map(|a| a.target_ref.as_ref().unwrap().uid.clone().unwrap())
        .collect();
    assert_eq!(uids, ["a", "b"]);
}

fn web() -> Value {
    service(
        "web",
        json!({"selector": {"app": "web"}, "ports": [
            {"name": "http", "port": 80, "targetPort": "http"},
            {"name": "metrics", "port": 9100, "targetPort": 9100},
        ]}),
    )
}

#[test]
fn pods_become_ready_and_not_ready_addresses() {
    let mut terminating = pod("leaving", "10.1.0.3", true);
    terminating["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
    let mut finished = pod("done", "10.1.0.4", true);
    finished["status"]["phase"] = json!("Failed");
    let mut no_http = pod("partial", "10.1.0.5", true);
    no_http["spec"]["containers"][0]["ports"] = json!([]);
    let pods: Vec<_> = [
        pod("ready", "10.1.0.1", true),
        pod("starting", "10.1.0.2", false),
        terminating,
        finished,
        no_http,
    ]
    .iter()
    .map(endpoint_pod)
    .collect();

    let subsets = desired_subsets(&view(&web()), &pods, false);
    assert_eq!(
        shape(&subsets),
        [
            // The pod without a port called http only backs the numbered port.
            (strings(&["10.1.0.1"]), strings(&["10.1.0.2"]), vec![8080]),
            (
                strings(&["10.1.0.1", "10.1.0.5"]),
                strings(&["10.1.0.2"]),
                vec![9100]
            ),
        ]
    );
    let address = &subsets[0].addresses.as_ref().unwrap()[0];
    assert_eq!(address.node_name.as_deref(), Some("node-1"));
    let target = address.target_ref.as_ref().unwrap();
    assert_eq!(
        (
            target.kind.as_deref(),
            target.name.as_deref(),
            target.namespace.as_deref()
        ),
        (Some("Pod"), Some("ready"), Some("ns"))
    );
    let port = &subsets[0].ports.as_ref().unwrap()[0];
    assert_eq!(
        (port.name.as_deref(), port.protocol.as_deref()),
        (Some("http"), Some("TCP"))
    );

    // With not-ready addresses published, starting and terminating pods count as ready.
    let mut publishing = web();
    publishing["spec"]["publishNotReadyAddresses"] = json!(true);
    let subsets = desired_subsets(&view(&publishing), &pods, false);
    assert_eq!(
        shape(&subsets)[0],
        (
            strings(&["10.1.0.1", "10.1.0.2", "10.1.0.3"]),
            vec![],
            vec![8080]
        )
    );
}

#[test]
fn only_a_headless_service_has_endpoints_without_ports() {
    let pods = [endpoint_pod(&pod("a", "10.1.0.1", true))];
    let headless = view(&service(
        "web",
        json!({"selector": {"app": "web"}, "clusterIP": "None"}),
    ));
    assert_eq!(
        shape(&desired_subsets(&headless, &pods, false)),
        [(strings(&["10.1.0.1"]), vec![], vec![])]
    );
    let portless = view(&service("web", json!({"selector": {"app": "web"}})));
    assert!(desired_subsets(&portless, &pods, false).is_empty());
}

fn many(ready: usize, not_ready: usize) -> EndpointSubset {
    let ips = |prefix: &str, count: usize| -> Vec<String> {
        (0..count)
            .map(|i| format!("{prefix}.{}.{}", i / 250, i % 250))
            .collect()
    };
    let ready = ips("10.1", ready);
    let not_ready = ips("10.2", not_ready);
    subset(
        &ready.iter().map(String::as_str).collect::<Vec<_>>(),
        &not_ready.iter().map(String::as_str).collect::<Vec<_>>(),
        &[("", 80)],
    )
}

/// Ready and not-ready addresses per subset.
type Counts = Vec<(usize, usize)>;

fn counts(subsets: &[EndpointSubset]) -> Counts {
    subsets
        .iter()
        .map(|s| {
            (
                s.addresses.as_ref().map_or(0, Vec::len),
                s.not_ready_addresses.as_ref().map_or(0, Vec::len),
            )
        })
        .collect()
}

#[test]
fn truncation_table() {
    let cases: Vec<(&str, Vec<EndpointSubset>, bool, Counts)> = vec![
        ("at capacity", vec![many(1000, 0)], false, vec![(1000, 0)]),
        (
            "ready and not ready at capacity",
            vec![many(600, 400)],
            false,
            vec![(600, 400)],
        ),
        (
            "ready over capacity",
            vec![many(1001, 0)],
            true,
            vec![(1000, 0)],
        ),
        (
            "not ready goes first",
            vec![many(900, 200)],
            true,
            vec![(900, 100)],
        ),
        (
            "ready over capacity drops all not ready",
            vec![many(1200, 50)],
            true,
            vec![(1000, 0)],
        ),
        (
            "subsets keep their share",
            vec![many(1500, 0), many(500, 0)],
            true,
            vec![(750, 0), (250, 0)],
        ),
        (
            "not ready is shared out over subsets",
            vec![many(400, 300), many(400, 100)],
            true,
            vec![(400, 150), (400, 50)],
        ),
    ];
    for (name, mut subsets, truncated, expected) in cases {
        assert_eq!(truncate(&mut subsets), truncated, "{name}");
        assert_eq!(counts(&subsets), expected, "{name}");
    }
}

#[test]
fn labels_follow_the_service_plus_the_controllers_own() {
    let service = view(&web());
    let new = next_endpoints(None, &service, vec![], None).unwrap();
    let labels = new.metadata.labels.clone().unwrap();
    assert_eq!(labels["tier"], "web");
    assert_eq!(labels[LABEL_MANAGED_BY], "endpoint-controller");
    assert!(!labels.contains_key(LABEL_HEADLESS));
    assert_eq!(new.subsets, None);
    assert_eq!(next_endpoints(Some(&new), &service, vec![], None), None);

    let headless = view(&service_with_cluster_ip("None"));
    let created = next_endpoints(None, &headless, vec![], None).unwrap();
    assert!(
        created
            .metadata
            .labels
            .unwrap()
            .contains_key(LABEL_HEADLESS)
    );

    let mut foreign = new.clone();
    foreign
        .metadata
        .labels
        .as_mut()
        .unwrap()
        .insert("extra".to_owned(), "x".to_owned());
    let corrected = next_endpoints(Some(&foreign), &service, vec![], None).unwrap();
    assert!(!corrected.metadata.labels.unwrap().contains_key("extra"));
}

fn service_with_cluster_ip(ip: &str) -> Value {
    let mut service = web();
    service["spec"]["clusterIP"] = json!(ip);
    service
}

#[test]
fn over_capacity_is_marked_and_the_mark_removed_again() {
    let service = view(&web());
    let over = next_endpoints(None, &service, vec![many(1001, 0)], None).unwrap();
    assert_eq!(
        over.metadata.annotations.as_ref().unwrap()[OVER_CAPACITY_ANNOTATION],
        "truncated"
    );
    assert_eq!(counts(over.subsets.as_deref().unwrap()), [(1000, 0)]);
    let back = next_endpoints(Some(&over), &service, vec![many(10, 0)], None).unwrap();
    assert_eq!(back.metadata.annotations, None);
}

fn controller(cluster: &Cluster) -> Arc<EndpointsController> {
    EndpointsController::new(&cluster.ctx, cluster.selectors.clone())
}

async fn stored(cluster: &Cluster, name: &str) -> Option<Endpoints> {
    cluster.refresh(ENDPOINTS).await;
    cluster
        .ctx
        .informers
        .informer(&ENDPOINTS)
        .get("ns", name)
        .map(|e| e.decode().unwrap())
}

#[tokio::test(start_paused = true)]
async fn the_controller_follows_services_and_pods() {
    let cluster = Cluster::new();
    cluster.create(SERVICES.clone(), web()).await;
    cluster
        .create(PODS.clone(), pod("a", "10.1.0.1", true))
        .await;
    let controller = controller(&cluster);
    cluster.refresh_all().await;
    assert_eq!(drain(controller.queue()).await, ["ns/web"]);

    let key = ObjectKey::new("ns", "web");
    controller.sync_service(&key).await.unwrap();
    let endpoints = stored(&cluster, "web").await.unwrap();
    assert_eq!(
        shape(endpoints.subsets.as_deref().unwrap()),
        [(strings(&["10.1.0.1"]), vec![], vec![8080, 9100])]
    );
    let revision = cluster.client.revision();
    controller.sync_service(&key).await.unwrap();
    assert_eq!(cluster.client.revision(), revision);

    // A pod turning not ready moves its address.
    let changed = "2026-01-01T00:00:10Z";
    cluster
        .patch(
            PODS.clone(),
            "ns",
            "a",
            json!({"status": {"conditions": [{"type": "Ready", "status": "False", "lastTransitionTime": changed}]}}),
        )
        .await;
    cluster.refresh_all().await;
    assert_eq!(drain(controller.queue()).await, ["ns/web"]);
    controller.sync_service(&key).await.unwrap();
    // The cache has not seen that write yet.
    assert!(controller.sync_service(&key).await.is_err());
    let endpoints = stored(&cluster, "web").await.unwrap();
    assert_eq!(
        endpoints.metadata.annotations.as_ref().unwrap()["endpoints.kubernetes.io/last-change-trigger-time"],
        changed
    );
    assert_eq!(
        shape(endpoints.subsets.as_deref().unwrap()),
        [(vec![], strings(&["10.1.0.1"]), vec![8080, 9100])]
    );
    controller.sync_service(&key).await.unwrap();

    // Deleting the Service deletes its Endpoints.
    cluster.delete(SERVICES.clone(), "ns", "web").await;
    cluster.refresh_all().await;
    assert_eq!(drain(controller.queue()).await, ["ns/web"]);
    controller.sync_service(&key).await.unwrap();
    assert!(stored(&cluster, "web").await.is_none());
}

#[tokio::test(start_paused = true)]
async fn an_update_keeps_what_the_type_does_not_know() {
    let cluster = Cluster::new();
    cluster.create(SERVICES.clone(), web()).await;
    cluster
        .create(PODS.clone(), pod("a", "10.1.0.1", true))
        .await;
    let controller = controller(&cluster);
    cluster.refresh_all().await;
    let key = ObjectKey::new("ns", "web");
    controller.sync_service(&key).await.unwrap();
    cluster.refresh_all().await;
    let future = json!({"future": {"a": 1}});
    cluster.patch(ENDPOINTS, "ns", "web", future).await;
    cluster
        .create(PODS.clone(), pod("b", "10.1.0.2", true))
        .await;
    cluster.refresh_all().await;

    controller.sync_service(&key).await.unwrap();
    let endpoints = cluster.raw(ENDPOINTS, "ns", "web").await;
    let addresses = endpoints["subsets"][0]["addresses"].as_array().unwrap();
    assert_eq!(addresses.len(), 2);
    assert_eq!(endpoints["future"], json!({"a": 1}));
}

#[tokio::test(start_paused = true)]
async fn leftovers_without_a_service_are_removed_at_start() {
    let cluster = Cluster::new();
    cluster
        .create(SERVICES.clone(), service("manual", json!({})))
        .await;
    for (name, annotations) in [
        ("manual", json!({})),
        ("orphan", json!({})),
        ("lock", json!({LEADER_ANNOTATION: "{}"})),
    ] {
        cluster
            .create(
                ENDPOINTS,
                json!({"metadata": {"name": name, "namespace": "ns", "annotations": annotations}}),
            )
            .await;
    }
    let controller = controller(&cluster);
    cluster.refresh_all().await;
    controller.queue_leftovers();
    let queued = drain(controller.queue()).await;
    assert_eq!(queued, ["ns/manual", "ns/orphan"]);
    for name in ["manual", "orphan"] {
        controller
            .sync_service(&ObjectKey::new("ns", name))
            .await
            .unwrap();
    }
    assert!(
        stored(&cluster, "manual").await.is_some(),
        "a Service without selector keeps its Endpoints"
    );
    assert!(stored(&cluster, "orphan").await.is_none());
    assert!(stored(&cluster, "lock").await.is_some());
}

#[tokio::test(start_paused = true)]
async fn deleted_endpoints_of_a_service_come_back() {
    let cluster = Cluster::new();
    cluster.create(SERVICES.clone(), web()).await;
    let controller = controller(&cluster);
    cluster.refresh_all().await;
    let key = ObjectKey::new("ns", "web");
    controller.sync_service(&key).await.unwrap();
    cluster.refresh_all().await;
    drain(controller.queue()).await;
    cluster.delete(ENDPOINTS, "ns", "web").await;
    cluster.refresh(ENDPOINTS).await;
    assert_eq!(drain(controller.queue()).await, ["ns/web"]);
    controller.sync_service(&key).await.unwrap();
    assert!(stored(&cluster, "web").await.is_some());
}

#[tokio::test(start_paused = true)]
async fn the_running_controller_clears_leftovers_and_reports_failed_writes() {
    let h = Harness::new();
    let leftover = json!({"metadata": {"name": "gone"}});
    h.create(&ENDPOINTS, "ns", &leftover).await;
    let selectors = ServiceSelectors::new(&h.ctx);
    let controller = EndpointsController::new(&h.ctx, selectors);
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let running = tokio::spawn(controller.run(h.ctx.informers.clone(), 1, stopped));
    h.settle().await;
    assert!(h.try_get(&ENDPOINTS, "ns", "gone").await.is_none());

    // Created by hand while its Service does not exist yet, an Endpoints object stays.
    h.create(&ENDPOINTS, "ns", &json!({"metadata": {"name": "early"}}))
        .await;
    h.settle().await;
    assert!(h.try_get(&ENDPOINTS, "ns", "early").await.is_some());

    h.fail_creates(Some((&ENDPOINTS, Status::internal_error("disk full"))));
    h.create(&SERVICES, "ns", &web()).await;
    h.settle().await;
    h.fail_creates(None);
    let events = h.events().await;
    assert_eq!(
        events[0],
        (
            "FailedToCreateEndpoint".to_owned(),
            "Failed to create endpoint for service ns/web: Internal error occurred: disk full"
                .to_owned()
        )
    );
    h.advance(std::time::Duration::from_secs(1)).await;
    assert!(h.try_get(&ENDPOINTS, "ns", "web").await.is_some());

    stop.send_replace(true);
    running.await.unwrap();
    h.stop().await;
}
