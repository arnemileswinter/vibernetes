use v8s_api::client::fake::FakeClient;
use v8s_api::client::{DeleteOptions, Patch};

use super::*;

fn config(address: &str, cidr: &str) -> KubernetesServiceConfig {
    KubernetesServiceConfig {
        advertise_address: address.parse().unwrap(),
        secure_port: 6443,
        service_cidr: cidr.parse().unwrap(),
        service_port: 443,
    }
}

struct Fixture {
    client: Arc<FakeClient>,
    controller: KubernetesService,
}

fn fixture(config: KubernetesServiceConfig) -> Fixture {
    let client = Arc::new(FakeClient::new());
    Fixture {
        controller: KubernetesService::new(client.clone(), config),
        client,
    }
}

impl Fixture {
    async fn get(&self, gvr: GroupVersionResource) -> Value {
        self.controller.get(gvr).await.unwrap().unwrap()
    }
}

#[tokio::test]
async fn service_endpoints_and_slice_are_created_once() {
    let f = fixture(config("192.168.1.10", "10.96.0.0/12"));
    f.controller.reconcile().await.unwrap();

    let service = f.get(SERVICES).await;
    assert_eq!(service["spec"]["clusterIP"], "10.96.0.1");
    assert_eq!(
        service["spec"]["ports"],
        json!([{"name": "https", "protocol": "TCP", "port": 443, "targetPort": 6443}])
    );
    assert_eq!(
        service["metadata"]["labels"],
        json!({"provider": "kubernetes", "component": "apiserver"})
    );
    assert_eq!(service["spec"]["type"], "ClusterIP");
    assert!(service["spec"].get("selector").is_none());

    let endpoints = f.get(ENDPOINTS).await;
    assert_eq!(
        endpoints["subsets"],
        json!([{
            "addresses": [{"ip": "192.168.1.10"}],
            "ports": [{"name": "https", "port": 6443, "protocol": "TCP"}],
        }])
    );
    assert_eq!(endpoints["metadata"]["labels"][LABEL_SKIP_MIRROR], "true");

    let slice = f.get(ENDPOINT_SLICES).await;
    assert_eq!(slice["addressType"], "IPv4");
    assert_eq!(
        slice["metadata"]["labels"],
        json!({LABEL_SERVICE_NAME: "kubernetes"})
    );
    assert_eq!(
        slice["endpoints"],
        json!([{"addresses": ["192.168.1.10"], "conditions": {"ready": true}}])
    );
    assert_eq!(
        slice["ports"],
        json!([{"name": "https", "port": 6443, "protocol": "TCP"}])
    );

    let revision = f.client.revision();
    f.controller.reconcile().await.unwrap();
    assert_eq!(f.client.revision(), revision);
}

#[tokio::test]
async fn foreign_addresses_and_deletions_are_put_right() {
    let f = fixture(config("192.168.1.10", "10.96.0.0/12"));
    f.controller.reconcile().await.unwrap();
    let merge = |body: &str| Patch::merge(body.to_owned());
    let options = WriteOptions::default();
    let target = |gvr| ResourceScope::namespaced(gvr, NAMESPACE).object(NAME);
    f.client
        .patch(
            &target(ENDPOINTS),
            merge(r#"{"subsets":[{"addresses":[{"ip":"192.168.1.99"}],"ports":[{"name":"https","port":6443,"protocol":"TCP"}]}],"metadata":{"labels":{"endpointslice.kubernetes.io/skip-mirror":null}}}"#),
            &options,
        )
        .await
        .unwrap();
    f.client
        .patch(
            &target(ENDPOINT_SLICES),
            merge(r#"{"endpoints":[]}"#),
            &options,
        )
        .await
        .unwrap();
    f.client
        .delete(&target(SERVICES), &DeleteOptions::default())
        .await
        .unwrap();

    f.controller.reconcile().await.unwrap();
    let endpoints = f.get(ENDPOINTS).await;
    assert_eq!(
        endpoints["subsets"][0]["addresses"],
        json!([{"ip": "192.168.1.10"}])
    );
    assert_eq!(endpoints["metadata"]["labels"][LABEL_SKIP_MIRROR], "true");
    assert_eq!(
        f.get(ENDPOINT_SLICES).await["endpoints"][0]["addresses"],
        json!(["192.168.1.10"])
    );
    assert_eq!(f.get(SERVICES).await["spec"]["clusterIP"], "10.96.0.1");
}

#[tokio::test]
async fn an_existing_service_is_left_as_it_is() {
    let f = fixture(config("192.168.1.10", "10.96.0.0/12"));
    f.controller.reconcile().await.unwrap();
    f.client
        .patch(
            &ResourceScope::namespaced(SERVICES, NAMESPACE).object(NAME),
            Patch::merge(r#"{"spec":{"sessionAffinity":"ClientIP"}}"#),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    f.controller.reconcile().await.unwrap();
    assert_eq!(f.get(SERVICES).await["spec"]["sessionAffinity"], "ClientIP");
}

#[tokio::test]
async fn an_ipv6_server_gets_an_ipv6_slice_replacing_one_of_the_other_family() {
    let f = fixture(config("192.168.1.10", "10.96.0.0/12"));
    f.controller.reconcile().await.unwrap();
    let v6 = KubernetesService::new(f.client.clone(), config("fd00::10", "fd00:96::/112"));
    v6.reconcile().await.unwrap();
    let slice = f.get(ENDPOINT_SLICES).await;
    assert_eq!(slice["addressType"], "IPv6");
    assert_eq!(slice["endpoints"][0]["addresses"], json!(["fd00::10"]));
}

#[tokio::test]
async fn a_service_range_without_a_second_address_is_an_error() {
    let f = fixture(config("192.168.1.10", "10.96.0.1/32"));
    let error = f.controller.reconcile().await.unwrap_err();
    assert!(error.message.contains("10.96.0.1/32"), "{error}");
}

#[tokio::test(start_paused = true)]
async fn run_reconciles_at_once_and_every_interval_and_withdraws_on_shutdown() {
    let f = fixture(config("192.168.1.10", "10.96.0.0/12"));
    let client = f.client.clone();
    let controller = Arc::new(f.controller);
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let running = tokio::spawn({
        let controller = controller.clone();
        async move { controller.run(stopped).await }
    });
    tokio::time::sleep(Duration::from_millis(10)).await;
    let target = ResourceScope::namespaced(ENDPOINT_SLICES, NAMESPACE).object(NAME);
    assert!(client.get(&target).await.is_ok());
    client
        .delete(&target, &DeleteOptions::default())
        .await
        .unwrap();
    tokio::time::sleep(INTERVAL).await;
    assert!(client.get(&target).await.is_ok());

    stop.send_replace(true);
    running.await.unwrap();
    let slice = controller.get(ENDPOINT_SLICES).await.unwrap().unwrap();
    assert_eq!(slice["endpoints"], json!([]));
    let endpoints = controller.get(ENDPOINTS).await.unwrap().unwrap();
    assert_eq!(endpoints["subsets"], json!([]));
    assert!(controller.get(SERVICES).await.unwrap().is_some());
}
