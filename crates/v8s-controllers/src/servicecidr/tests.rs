use serde_json::json;
use v8s_api::client::fake::FakeClient;
use v8s_api::client::{DeleteOptions, ListWatchEvent};

use super::*;
use crate::framework::testing::Harness;
use crate::serviceaccount::tests::{context, create, list};

fn service_cidr(name: &str, primary: &str, secondary: &str) -> Value {
    let cidrs: Vec<&str> = [primary, secondary]
        .into_iter()
        .filter(|cidr| !cidr.is_empty())
        .collect();
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "ServiceCIDR",
        "metadata": {"name": name},
        "spec": {"cidrs": cidrs},
    })
}

fn ip_address(name: &str) -> Value {
    let family = if name.contains(':') { "IPv6" } else { "IPv4" };
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "IPAddress",
        "metadata": {"name": name, "labels": {
            "ipaddress.kubernetes.io/ip-family": family,
            MANAGED_BY_LABEL: ALLOCATOR,
        }},
        "spec": {"parentRef": {"resource": "services", "namespace": "default", "name": "s"}},
    })
}

const DEFAULT: &str = "kubernetes";

struct Fixture {
    client: Arc<FakeClient>,
    ctx: Context,
    controller: Arc<ServiceCidrController>,
}

impl Fixture {
    async fn new(cidrs: &[Value], ips: &[Value]) -> Self {
        let client = Arc::new(FakeClient::new());
        let ctx = context(&client);
        let controller = ServiceCidrController::new(&ctx);
        for cidr in cidrs {
            create(&client, SERVICE_CIDRS, None, cidr).await;
        }
        for ip in ips {
            create(&client, IP_ADDRESSES, None, ip).await;
        }
        let fixture = Self {
            client,
            ctx,
            controller,
        };
        fixture.fill().await;
        fixture
    }

    async fn fill(&self) {
        for gvr in [SERVICE_CIDRS, IP_ADDRESSES] {
            let objects = list(&self.client, gvr.clone()).await;
            self.ctx
                .informers
                .informer(&gvr)
                .apply(ListWatchEvent::Replace(objects));
        }
    }

    async fn object(&self, body: &Value) -> Object {
        let client = FakeClient::new();
        let gvr = if body["kind"] == "IPAddress" {
            IP_ADDRESSES
        } else {
            SERVICE_CIDRS
        };
        create(&client, gvr, None, body).await
    }
}

fn all_ranges() -> Vec<Value> {
    vec![
        service_cidr(DEFAULT, "192.168.0.0/24", "2001:db2::/64"),
        service_cidr("overlapping", "192.168.0.0/24", "2001:db2::/64"),
        service_cidr("overlapping2", "192.168.0.0/26", "2001:db2::/96"),
        service_cidr("unrelated", "10.0.0.0/24", ""),
        service_cidr("unrelated2", "10.0.0.0/16", ""),
    ]
}

#[tokio::test]
async fn can_delete_as_upstream() {
    let default = || service_cidr(DEFAULT, "192.168.0.0/24", "2001:db2::/64");
    let other = |primary: &str| service_cidr("overlapping", primary, "2001:db2::/64");
    let cases: Vec<(&str, Vec<Value>, Vec<Value>, bool)> = vec![
        ("empty", vec![], vec![], true),
        ("CIDR and no IPs", vec![default()], vec![], true),
        (
            "CIDR with IPs",
            vec![default()],
            vec![ip_address("192.168.0.24")],
            false,
        ),
        (
            "CIDR without IPs",
            vec![default()],
            vec![ip_address("192.168.1.24")],
            true,
        ),
        (
            "IPv4 address referencing the subnet address",
            vec![default()],
            vec![ip_address("192.168.0.0")],
            true,
        ),
        (
            "IPv4 address referencing the broadcast address",
            vec![default()],
            vec![ip_address("192.168.0.255")],
            true,
        ),
        (
            "IPv6 address referencing the broadcast address",
            vec![default()],
            vec![ip_address("2001:db2::ffff:ffff:ffff:ffff")],
            false,
        ),
        (
            "same range overlapping and IPs",
            vec![default(), other("192.168.0.0/24")],
            vec![ip_address("192.168.0.23")],
            true,
        ),
        (
            "smaller range overlapping and IPs",
            vec![default(), other("192.168.0.0/26")],
            vec![ip_address("192.168.0.23")],
            true,
        ),
        (
            "smaller range overlapping but IPs orphan",
            vec![default(), other("192.168.0.0/28")],
            vec![ip_address("192.168.0.23")],
            false,
        ),
        (
            "larger range overlapping and IPs",
            vec![default(), other("192.168.0.0/16")],
            vec![ip_address("192.168.0.23")],
            true,
        ),
    ];
    for (name, cidrs, ips, want) in cases {
        let f = Fixture::new(&cidrs, &ips).await;
        let deleted = f.object(&default()).await;
        let got = can_delete(
            &deleted,
            &f.controller.ranges(),
            &f.controller.ip_addresses.list(),
        );
        assert_eq!(got, want, "{name}");
    }
}

#[tokio::test]
async fn an_address_names_the_ranges_that_hold_it() {
    let two = vec![
        service_cidr(DEFAULT, "192.168.0.0/24", "2001:db2::/64"),
        service_cidr("overlapping", "192.168.0.0/24", "2001:db2::/96"),
        service_cidr("unrelated", "10.0.0.0/24", ""),
        service_cidr("unrelated2", "10.0.0.0/16", ""),
    ];
    let cases: Vec<(&str, Vec<Value>, &str, Vec<&str>)> = vec![
        ("empty", vec![], "192.168.0.23", vec![]),
        (
            "one CIDR",
            vec![all_ranges().remove(0), all_ranges().remove(3)],
            "192.168.0.23",
            vec![DEFAULT],
        ),
        (
            "two equal CIDR",
            two,
            "192.168.0.23",
            vec![DEFAULT, "overlapping"],
        ),
        (
            "two same and one larger",
            all_ranges(),
            "192.168.0.23",
            vec![DEFAULT, "overlapping", "overlapping2"],
        ),
        ("IPv4 subnet address", all_ranges(), "192.168.0.0", vec![]),
        (
            "IPv4 broadcast address of the smaller range",
            all_ranges(),
            "192.168.0.63",
            vec![DEFAULT, "overlapping"],
        ),
        ("IPv6 subnet address", all_ranges(), "2001:db2::", vec![]),
        (
            "IPv6 last address",
            all_ranges(),
            "2001:db2::ffff:ffff:ffff:ffff",
            vec![DEFAULT, "overlapping"],
        ),
    ];
    for (name, cidrs, ip, want) in cases {
        let f = Fixture::new(&cidrs, &[]).await;
        let address = f.object(&ip_address(ip)).await;
        assert_eq!(f.controller.containing(&address), want, "{name}");
    }
    let f = Fixture::new(&all_ranges(), &[]).await;
    let mut unmanaged = ip_address("192.168.0.23");
    unmanaged["metadata"]["labels"] = json!({});
    let unmanaged = f.object(&unmanaged).await;
    assert!(f.controller.containing(&unmanaged).is_empty());
}

#[tokio::test]
async fn a_range_names_the_ranges_it_overlaps() {
    let default = service_cidr(DEFAULT, "192.168.0.0/24", "2001:db2::/64");
    let cases: Vec<(&str, Vec<Value>, Vec<&str>)> = vec![
        ("empty", vec![], vec![]),
        (
            "one CIDR",
            vec![
                all_ranges().remove(0),
                all_ranges().remove(3),
                all_ranges().remove(4),
            ],
            vec![DEFAULT],
        ),
        (
            "two same and one larger",
            all_ranges(),
            vec![DEFAULT, "overlapping", "overlapping2"],
        ),
    ];
    for (name, cidrs, want) in cases {
        let f = Fixture::new(&cidrs, &[]).await;
        let object = f.object(&default).await;
        assert_eq!(f.controller.overlapping(&object), want, "{name}");
    }
}

async fn ready(h: &Harness, name: &str) -> Value {
    let object: Value = h.get(&SERVICE_CIDRS, "", name).await;
    object["status"]["conditions"][0].clone()
}

#[tokio::test(start_paused = true)]
async fn a_range_is_protected_made_ready_and_released_when_unused() {
    let mut h = Harness::new();
    h.start(ServiceCidrController::new(&h.ctx));
    h.create(
        &SERVICE_CIDRS,
        "",
        &service_cidr(DEFAULT, "192.168.0.0/24", ""),
    )
    .await;
    h.settle().await;
    let object: Value = h.get(&SERVICE_CIDRS, "", DEFAULT).await;
    assert_eq!(object["metadata"]["finalizers"], json!([FINALIZER]));
    let condition = ready(&h, DEFAULT).await;
    assert_eq!(condition["type"], "Ready");
    assert_eq!(condition["status"], "True");
    assert_eq!(condition["message"], READY_MESSAGE);

    // An address only this range holds keeps the deleted range.
    h.create(&IP_ADDRESSES, "", &ip_address("192.168.0.1"))
        .await;
    h.delete(&SERVICE_CIDRS, "", DEFAULT).await;
    h.advance(DELETION_GRACE_PERIOD * 2).await;
    let condition = ready(&h, DEFAULT).await;
    assert_eq!(condition["status"], "False");
    assert_eq!(condition["reason"], "Terminating");
    assert_eq!(condition["message"], IN_USE_MESSAGE);

    // Once the address is gone the range goes, after the grace period.
    h.client
        .delete(
            &ResourceRef::cluster(IP_ADDRESSES, "192.168.0.1"),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    h.advance(DELETION_GRACE_PERIOD * 2).await;
    assert!(h.try_get(&SERVICE_CIDRS, "", DEFAULT).await.is_none());
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_deleted_range_waits_out_the_grace_period_and_a_covered_one_goes_despite_addresses() {
    let mut h = Harness::new();
    h.start(ServiceCidrController::new(&h.ctx));
    h.create(
        &SERVICE_CIDRS,
        "",
        &service_cidr("small", "192.168.0.0/24", ""),
    )
    .await;
    h.create(
        &SERVICE_CIDRS,
        "",
        &service_cidr("large", "192.168.0.0/16", ""),
    )
    .await;
    h.create(&IP_ADDRESSES, "", &ip_address("192.168.0.1"))
        .await;
    h.settle().await;
    h.delete(&SERVICE_CIDRS, "", "small").await;
    h.advance(DELETION_GRACE_PERIOD / 2).await;
    assert!(h.try_get(&SERVICE_CIDRS, "", "small").await.is_some());
    h.advance(DELETION_GRACE_PERIOD).await;
    assert!(h.try_get(&SERVICE_CIDRS, "", "small").await.is_none());
    assert!(h.try_get(&SERVICE_CIDRS, "", "large").await.is_some());
    h.stop().await;
}
