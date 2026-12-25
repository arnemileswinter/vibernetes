use std::time::Duration;

use serde_json::{Value, json};

use super::*;
use crate::framework::testing::{Harness, metric};

fn cidr(text: &str) -> Cidr {
    text.parse().unwrap()
}

fn set(cluster: &str, node_prefix: u8) -> CidrSet {
    CidrSet::new(cidr(cluster), node_prefix).unwrap()
}

#[test]
fn subnets_are_handed_out_in_order_until_none_is_left() {
    let cases = [
        (
            "127.123.234.0/28",
            30,
            ["127.123.234.0/30", "127.123.234.4/30"],
            4,
        ),
        (
            "beef:1234::/60",
            62,
            ["beef:1234::/62", "beef:1234:0:4::/62"],
            4,
        ),
        ("10.0.0.0/8", 24, ["10.0.0.0/24", "10.0.1.0/24"], 65536),
    ];
    for (cluster, node_prefix, first, count) in cases {
        let mut set = set(cluster, node_prefix);
        assert_eq!(set.count, count, "{cluster}");
        assert_eq!(set.allocate_next().unwrap().to_string(), first[0]);
        assert_eq!(set.allocate_next().unwrap().to_string(), first[1]);
        for _ in 2..count {
            set.allocate_next().unwrap();
        }
        assert_eq!(set.allocate_next(), Err(IpamError::Exhausted), "{cluster}");
    }
}

#[test]
fn a_range_of_one_subnet_gives_exactly_that() {
    let mut set = set("127.123.234.0/24", 24);
    assert_eq!(set.allocate_next().unwrap(), cidr("127.123.234.0/24"));
    assert_eq!(set.allocate_next(), Err(IpamError::Exhausted));
    set.release(&cidr("127.123.234.0/24")).unwrap();
    assert_eq!(set.allocate_next().unwrap(), cidr("127.123.234.0/24"));
}

#[test]
fn a_released_subnet_is_reused_only_after_the_rest() {
    let mut set = set("10.0.0.0/22", 24);
    let first = set.allocate_next().unwrap();
    assert_eq!(first, cidr("10.0.0.0/24"));
    set.release(&first).unwrap();
    let after: Vec<String> = (0..4)
        .map(|_| set.allocate_next().unwrap().to_string())
        .collect();
    assert_eq!(
        after,
        ["10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24", "10.0.0.0/24"]
    );
    // Releasing twice, or what was never taken, changes nothing.
    set.release(&first).unwrap();
    set.release(&first).unwrap();
    assert_eq!(set.allocated, 3);
}

#[test]
fn occupying_takes_every_subnet_a_range_overlaps() {
    // (cluster, node prefix, occupied, subnets taken)
    let cases = [
        ("127.0.0.0/8", 16, "127.0.0.0/8", Some(256)),
        ("127.0.0.0/8", 16, "126.0.0.0/7", Some(256)),
        ("127.0.0.0/8", 16, "127.0.0.0/2", Some(256)),
        ("127.0.0.0/8", 16, "127.5.0.0/16", Some(1)),
        ("127.0.0.0/8", 16, "127.5.3.0/24", Some(1)),
        ("127.0.0.0/8", 16, "127.4.0.0/15", Some(2)),
        ("127.0.0.0/8", 20, "127.1.0.0/16", Some(16)),
        ("10.244.0.0/16", 24, "10.96.0.0/12", None),
        ("10.244.0.0/16", 24, "fd00::/64", None),
        ("fd00:10::/48", 64, "fd00:10:0:5::/64", Some(1)),
        ("fd00:10::/48", 64, "fd00:10:0:4::/62", Some(4)),
        ("fd00:10::/48", 64, "fd00:11::/48", None),
    ];
    for (cluster, node_prefix, occupied, taken) in cases {
        let mut set = set(cluster, node_prefix);
        let result = set.occupy(&cidr(occupied));
        match taken {
            Some(taken) => {
                result.unwrap();
                assert_eq!(set.allocated, taken, "{occupied} in {cluster}");
                set.release(&cidr(occupied)).unwrap();
                assert_eq!(set.allocated, 0);
            }
            None => assert!(
                matches!(result, Err(IpamError::OutOfRange { .. })),
                "{occupied} in {cluster}"
            ),
        }
    }
}

#[test]
fn allocation_skips_occupied_subnets() {
    let mut set = set("10.244.0.0/16", 24);
    set.occupy(&cidr("10.244.0.0/23")).unwrap();
    set.occupy(&cidr("10.244.3.0/24")).unwrap();
    assert_eq!(set.allocate_next().unwrap(), cidr("10.244.2.0/24"));
    assert_eq!(set.allocate_next().unwrap(), cidr("10.244.4.0/24"));
}

#[test]
fn node_subnets_must_fit_the_range_and_not_split_it_too_finely() {
    let new = |cluster: &str, node| CidrSet::new(cidr(cluster), node).map(|set| set.count);
    assert_eq!(new("10.244.0.0/16", 24), Ok(256));
    assert_eq!(new("10.0.0.0/8", 24), Ok(65536));
    assert_eq!(new("fd00::/48", 64), Ok(65536));
    assert!(matches!(
        new("10.244.0.0/16", 8),
        Err(IpamError::SubnetLargerThanRange { .. })
    ));
    assert!(matches!(
        new("10.0.0.0/8", 25),
        Err(IpamError::TooManySubnets { .. })
    ));
    assert!(matches!(
        new("fd00::/47", 64),
        Err(IpamError::TooManySubnets { .. })
    ));
}

#[test]
fn a_node_gets_one_subnet_per_range_or_none() {
    let config = NodeIpamConfig {
        node_mask_size_ipv4: 30,
        ..NodeIpamConfig::new(vec![cidr("10.0.0.0/29"), cidr("fd00::/48")])
    };
    let mut allocator = Allocator::new(&config).unwrap();
    let both =
        |cidrs: Vec<Cidr>| -> Vec<String> { cidrs.iter().map(ToString::to_string).collect() };
    assert_eq!(
        both(allocator.allocate().unwrap()),
        ["10.0.0.0/30", "fd00::/64"]
    );
    assert_eq!(
        both(allocator.allocate().unwrap()),
        ["10.0.0.4/30", "fd00:0:0:1::/64"]
    );
    // The IPv4 range is used up: the IPv6 subnet tried along with it is not lost.
    assert_eq!(allocator.allocate(), Err(IpamError::Exhausted));
    assert_eq!(allocator.sets[1].allocated, 2);

    let same_family = NodeIpamConfig::new(vec![cidr("10.0.0.0/16"), cidr("10.1.0.0/16")]);
    assert_eq!(
        Allocator::new(&same_family).unwrap_err(),
        IpamError::DuplicateFamily
    );
}

#[test]
fn held_subnets_are_checked_against_the_configuration() {
    let mut allocator = Allocator::new(&NodeIpamConfig::new(vec![cidr("10.244.0.0/16")])).unwrap();
    let cidrs = |items: &[&str]| -> Vec<String> { items.iter().map(|s| (*s).to_owned()).collect() };
    allocator.occupy("n", &cidrs(&["10.244.7.0/24"])).unwrap();
    assert_eq!(allocator.sets[0].allocated, 1);
    allocator.occupy("n", &cidrs(&["10.244.7.0/24"])).unwrap();
    assert_eq!(allocator.sets[0].allocated, 1);
    for bad in [
        &["not-a-cidr"][..],
        &["10.96.0.0/24"],
        &["10.244.8.0/24", "fd00::/64"],
    ] {
        assert!(
            matches!(allocator.occupy("n", &cidrs(bad)), Err(Error::Invalid(_))),
            "{bad:?}"
        );
    }
    allocator.release("n", &cidrs(&["10.244.7.0/24"])).unwrap();
    // The first subnet of the pair with an unknown second range was taken before the error.
    assert_eq!(allocator.sets[0].allocated, 1);
}

fn node(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": name}})
}

fn node_with(name: &str, cidrs: &[&str]) -> Value {
    json!({
        "apiVersion": "v1", "kind": "Node", "metadata": {"name": name},
        "spec": {"podCIDR": cidrs[0], "podCIDRs": cidrs},
    })
}

async fn cidrs_of(h: &Harness, name: &str) -> (Value, Value) {
    let node: Value = h.get(&NODES, "", name).await;
    (
        node["spec"]["podCIDR"].clone(),
        node["spec"]["podCIDRs"].clone(),
    )
}

fn start(h: &mut Harness, cluster: &[&str], node_mask_size_ipv4: u8) -> Arc<NodeIpamController> {
    let config = NodeIpamConfig {
        node_mask_size_ipv4,
        ..NodeIpamConfig::new(cluster.iter().map(|c| cidr(c)).collect())
    };
    let controller = NodeIpamController::new(&h.ctx, &config).unwrap();
    h.start(controller.clone());
    controller
}

#[tokio::test(start_paused = true)]
async fn nodes_get_a_subnet_once() {
    let mut h = Harness::new();
    start(&mut h, &["10.244.0.0/16"], 24);
    h.create(&NODES, "", &node("a")).await;
    h.settle().await;
    h.create(&NODES, "", &node("b")).await;
    h.settle().await;
    assert_eq!(
        cidrs_of(&h, "a").await,
        (json!("10.244.0.0/24"), json!(["10.244.0.0/24"]))
    );
    assert_eq!(cidrs_of(&h, "b").await.0, json!("10.244.1.0/24"));

    // Later changes to the node leave its subnet alone.
    let revision = h.client.revision();
    h.patch(
        &NODES,
        "",
        "a",
        &json!({"metadata": {"labels": {"x": "y"}}}),
    )
    .await;
    h.settle().await;
    assert_eq!(h.client.revision(), revision + 1);
    assert_eq!(cidrs_of(&h, "a").await.0, json!("10.244.0.0/24"));
    assert!(h.events().await.is_empty());
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn dual_stack_nodes_get_a_subnet_of_each_family() {
    let mut h = Harness::new();
    start(&mut h, &["10.244.0.0/16", "fd00:10:244::/56"], 24);
    h.create(&NODES, "", &node("a")).await;
    h.settle().await;
    assert_eq!(
        cidrs_of(&h, "a").await,
        (
            json!("10.244.0.0/24"),
            json!(["10.244.0.0/24", "fd00:10:244::/64"])
        )
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn subnets_held_at_start_are_not_handed_out_again() {
    let mut h = Harness::new();
    // The node without a subnet sorts first and is synced first.
    h.create(&NODES, "", &node("a-new")).await;
    h.create(&NODES, "", &node_with("b-old", &["10.244.0.0/24"]))
        .await;
    h.create(&NODES, "", &node_with("c-old", &["10.244.1.0/24"]))
        .await;
    start(&mut h, &["10.244.0.0/16"], 24);
    h.settle().await;
    assert_eq!(cidrs_of(&h, "a-new").await.0, json!("10.244.2.0/24"));
    assert_eq!(cidrs_of(&h, "b-old").await.0, json!("10.244.0.0/24"));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn the_subnet_of_a_deleted_node_is_free_again() {
    let mut h = Harness::new();
    start(&mut h, &["10.244.0.0/23"], 24);
    for name in ["a", "b"] {
        h.create(&NODES, "", &node(name)).await;
        h.settle().await;
    }
    h.create(&NODES, "", &node("c")).await;
    h.settle().await;
    assert_eq!(cidrs_of(&h, "c").await.0, Value::Null);
    let events = h.events().await;
    let expected = (
        "CIDRNotAvailable".to_owned(),
        "Node c status is now: CIDRNotAvailable".to_owned(),
    );
    assert!(!events.is_empty() && events.iter().all(|event| *event == expected));

    h.delete(&NODES, "", "a").await;
    // The node waiting for a subnet is retried with backoff.
    h.advance(Duration::from_secs(30)).await;
    assert_eq!(cidrs_of(&h, "c").await.0, json!("10.244.0.0/24"));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_node_that_got_a_subnet_behind_the_caches_back_keeps_it() {
    let mut h = Harness::new();
    let controller = start(&mut h, &["10.244.0.0/16"], 24);
    let stale = h.create(&NODES, "", &node("a")).await;
    h.settle().await;
    assert_eq!(cidrs_of(&h, "a").await.0, json!("10.244.0.0/24"));

    // A sync that still sees the node without a subnet allocates, finds the node served,
    // and gives the subnet back.
    let allocated = controller.allocator().allocate().unwrap();
    assert_eq!(allocated, [cidr("10.244.1.0/24")]);
    controller.assign(&stale, &allocated).await.unwrap();
    assert_eq!(cidrs_of(&h, "a").await.0, json!("10.244.0.0/24"));
    assert_eq!(controller.allocator().sets[0].allocated, 1);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn without_cluster_ranges_nothing_is_assigned() {
    let mut h = Harness::new();
    start(&mut h, &[], 24);
    h.create(&NODES, "", &node("a")).await;
    h.settle().await;
    assert_eq!(cidrs_of(&h, "a").await.0, Value::Null);
    assert!(h.events().await.is_empty());
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_running_controller_is_reported() {
    let running = |name: &str| {
        let labels = [("name", name), ("manager", "kube-controller-manager")];
        metric(&metrics::METRICS, "running_managed_controllers", &labels)
    };
    let mut h = Harness::new();
    let controller = start(&mut h, &["10.244.0.0/16"], 24);
    assert!(running("nodeipam") >= 1.0);
    h.stop().await;
    drop(controller);

    let other = Running::start("other");
    assert_eq!(running("other").to_string(), "1");
    drop(other);
    assert_eq!(running("other").to_string(), "0");
}
