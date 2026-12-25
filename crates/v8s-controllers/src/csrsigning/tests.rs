use serde_json::{Value, json};

use super::*;
use crate::certificates::KeyRole;
use crate::certificates::testing::{
    CLIENT_USAGES, FakeNodes, FakePki, SERVING_USAGES, csr, node_request,
};
use crate::framework::testing::Harness;

const YEAR: Duration = Duration::from_secs(365 * 86400);

#[test]
fn lifetime_follows_the_request_within_bounds() {
    for (requested, expected) in [
        (None, YEAR),
        (Some(3600), Duration::from_secs(3600)),
        (Some(600), Duration::from_secs(600)),
        (Some(599), Duration::from_secs(600)),
        (Some(1), Duration::from_secs(600)),
        (Some(0), Duration::from_secs(600)),
        (Some(-5), Duration::from_secs(600)),
        (Some(i32::MAX), YEAR),
    ] {
        assert_eq!(lifetime(requested, YEAR), expected, "{requested:?}");
    }
    assert_eq!(
        lifetime(Some(86400), Duration::from_secs(3600)),
        Duration::from_secs(3600)
    );
}

#[test]
fn client_usages() {
    let usages =
        |names: &[&str]| -> Vec<String> { names.iter().map(ToString::to_string).collect() };
    assert_eq!(validate_client(&usages(&["client auth"])), Ok(()));
    assert_eq!(
        validate_client(&usages(&[
            "client auth",
            "digital signature",
            "key encipherment"
        ])),
        Ok(())
    );
    assert_eq!(
        validate_client(&usages(&["digital signature"])).unwrap_err(),
        "missing required usage for client certificate: client auth"
    );
    assert_eq!(
        validate_client(&usages(&["client auth", "server auth"])).unwrap_err(),
        "invalid usage for client certificate: server auth"
    );
}

fn approved(mut request: Value) -> Value {
    request["status"] = json!({"conditions": [{"type": "Approved", "status": "True"}]});
    request
}

async fn outcome(h: &Harness, name: &str) -> (Option<Value>, Option<String>) {
    let csr: CertificateSigningRequest = h.get(&CERTIFICATE_SIGNING_REQUESTS, "", name).await;
    let certificate = certificates::certificate(&csr);
    let failure = certificates::conditions(&csr)
        .iter()
        .find(|condition| condition.type_ == "Failed")
        .map(|condition| {
            assert_eq!(condition.status, "True");
            assert_eq!(condition.reason.as_deref(), Some("SignerValidationFailure"));
            assert!(condition.last_update_time.is_some());
            condition.message.clone().unwrap()
        });
    (
        (!certificate.is_empty()).then(|| serde_json::from_slice(certificate).unwrap()),
        failure,
    )
}

#[tokio::test(start_paused = true)]
async fn approved_requests_of_built_in_signers_are_signed() {
    let mut h = Harness::new();
    h.start(CsrSigningController::new(
        &h.ctx,
        Arc::new(FakePki),
        Arc::new(FakeNodes::default()),
        YEAR,
    ));
    let user = Request {
        common_name: "jane".to_owned(),
        organizations: vec!["dev".to_owned(), "ops".to_owned()],
        ..Request::default()
    };
    let mut serving = node_request("n1");
    serving.dns_names = vec!["n1".to_owned()];
    let anything = Request {
        common_name: "whatever".to_owned(),
        uris: vec!["spiffe://x".to_owned()],
        ..Request::default()
    };
    let network = Request {
        common_name: "system:node-network:n1".to_owned(),
        organizations: vec!["system:node-networks".to_owned()],
        ..Request::default()
    };
    let cases = [
        ("client", KUBE_APISERVER_CLIENT, &user, CLIENT_USAGES),
        ("node-network", NODE_NETWORK_CLIENT, &network, CLIENT_USAGES),
        (
            "kubelet-client",
            KUBE_APISERVER_CLIENT_KUBELET,
            &node_request("n1"),
            CLIENT_USAGES,
        ),
        ("kubelet-serving", KUBELET_SERVING, &serving, SERVING_USAGES),
        (
            "legacy",
            LEGACY_UNKNOWN,
            &anything,
            &["code signing", "any"][..],
        ),
    ];
    for (name, signer, request, usages) in cases {
        let request = approved(csr(name, signer, "admin", &[], request, usages));
        h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &request).await;
    }
    let mut short = approved(csr(
        "short",
        KUBE_APISERVER_CLIENT,
        "admin",
        &[],
        &user,
        CLIENT_USAGES,
    ));
    short["spec"]["expirationSeconds"] = json!(3600);
    h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &short).await;
    h.settle().await;

    for (name, signer, request, usages) in cases {
        let (certificate, failure) = outcome(&h, name).await;
        assert_eq!(failure, None, "{name}");
        let certificate = certificate.unwrap();
        assert_eq!(certificate["signer"], signer);
        assert_eq!(certificate["cn"], request.common_name);
        assert_eq!(certificate["usages"], json!(usages));
        assert_eq!(certificate["ttl"], YEAR.as_secs());
    }
    assert_eq!(outcome(&h, "short").await.0.unwrap()["ttl"], 3600);
    // The approval is still there next to the certificate.
    let signed: CertificateSigningRequest =
        h.get(&CERTIFICATE_SIGNING_REQUESTS, "", "client").await;
    assert!(certificates::is_approved(&signed));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn requests_that_do_not_fit_their_signer_fail() {
    let mut h = Harness::new();
    h.start(CsrSigningController::new(
        &h.ctx,
        Arc::new(FakePki),
        Arc::new(FakeNodes::default()),
        YEAR,
    ));
    let node = node_request("n1");
    let mut serving = node.clone();
    serving.dns_names = vec!["n1".to_owned()];
    let admin = Request {
        common_name: "admin".to_owned(),
        organizations: vec!["system:masters".to_owned()],
        ..Request::default()
    };
    let cases = [
        (
            "no-client-auth",
            KUBE_APISERVER_CLIENT,
            &node,
            &["digital signature"][..],
            "missing required usage for client certificate: client auth",
        ),
        (
            "server-auth",
            KUBE_APISERVER_CLIENT,
            &node,
            &["client auth", "server auth"],
            "invalid usage for client certificate: server auth",
        ),
        (
            "not-a-node",
            KUBE_APISERVER_CLIENT_KUBELET,
            &admin,
            CLIENT_USAGES,
            "subject organization is not system:nodes",
        ),
        (
            "names-on-client",
            KUBE_APISERVER_CLIENT_KUBELET,
            &serving,
            CLIENT_USAGES,
            "DNS subjectAltNames are not allowed",
        ),
        (
            "no-names",
            KUBELET_SERVING,
            &node,
            SERVING_USAGES,
            "DNS or IP subjectAltName is required",
        ),
        (
            "serving-as-client",
            KUBELET_SERVING,
            &serving,
            CLIENT_USAGES,
            r#"usages did not match ["digital signature", "key encipherment", "server auth"]"#,
        ),
    ];
    for (name, signer, request, usages, _) in cases {
        let request = approved(csr(name, signer, "admin", &[], request, usages));
        h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &request).await;
    }
    h.settle().await;
    for (name, .., message) in cases {
        let (certificate, failure) = outcome(&h, name).await;
        assert_eq!(certificate, None, "{name}");
        assert_eq!(failure.as_deref(), Some(message), "{name}");
    }
    // A failure is recorded once.
    h.advance(Duration::from_secs(600)).await;
    let failed: CertificateSigningRequest = h
        .get(&CERTIFICATE_SIGNING_REQUESTS, "", "no-client-auth")
        .await;
    assert_eq!(certificates::conditions(&failed).len(), 2);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn everything_else_is_left_alone() {
    let mut h = Harness::new();
    h.start(CsrSigningController::new(
        &h.ctx,
        Arc::new(FakePki),
        Arc::new(FakeNodes::default()),
        YEAR,
    ));
    let node = node_request("n1");
    let pending = csr(
        "pending",
        KUBE_APISERVER_CLIENT_KUBELET,
        "u",
        &[],
        &node,
        CLIENT_USAGES,
    );
    let mut denied = pending.clone();
    denied["metadata"]["name"] = json!("denied");
    denied["status"] = json!({"conditions": [
        {"type": "Approved", "status": "True"}, {"type": "Denied", "status": "True"}]});
    let mut failed = pending.clone();
    failed["metadata"]["name"] = json!("failed");
    failed["status"] = json!({"conditions": [
        {"type": "Approved", "status": "True"}, {"type": "Failed", "status": "True"}]});
    let foreign = approved(csr(
        "foreign",
        "example.com/signer",
        "u",
        &[],
        &node,
        CLIENT_USAGES,
    ));
    let mut issued = approved(csr(
        "issued",
        KUBE_APISERVER_CLIENT_KUBELET,
        "u",
        &[],
        &node,
        CLIENT_USAGES,
    ));
    issued["status"]["certificate"] = json!("e30=");
    for request in [&pending, &denied, &failed, &foreign, &issued] {
        h.create(&CERTIFICATE_SIGNING_REQUESTS, "", request).await;
    }
    let before = h.client.revision();
    h.settle().await;
    assert_eq!(h.client.revision(), before);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_node_name_is_signed_only_for_a_key_it_belongs_to() {
    let mut h = Harness::new();
    let nodes = Arc::new(FakeNodes {
        refused: vec!["taken"],
        ..FakeNodes::default()
    });
    h.start(CsrSigningController::new(
        &h.ctx,
        Arc::new(FakePki),
        nodes.clone(),
        YEAR,
    ));
    let network = |node: &str| Request {
        common_name: format!("system:node-network:{node}"),
        organizations: vec!["system:node-networks".to_owned()],
        ..Request::default()
    };
    let serving = |node: &str| Request {
        dns_names: vec![node.to_owned()],
        ..node_request(node)
    };
    type Asked<'a> = &'a dyn Fn(&str) -> Request;
    let kinds: [(&str, &str, Asked<'_>, _); 5] = [
        (
            "kubelet",
            KUBE_APISERVER_CLIENT_KUBELET,
            &node_request,
            CLIENT_USAGES,
        ),
        ("network", NODE_NETWORK_CLIENT, &network, CLIENT_USAGES),
        ("serving", KUBELET_SERVING, &serving, SERVING_USAGES),
        // An administrator who approves by hand does not give the name away either.
        (
            "client",
            KUBE_APISERVER_CLIENT,
            &node_request,
            CLIENT_USAGES,
        ),
        ("legacy", LEGACY_UNKNOWN, &node_request, CLIENT_USAGES),
    ];
    for (kind, signer, request, usages) in kinds {
        for node in ["free", "taken", "unreadable"] {
            let name = format!("{kind}-{node}");
            let request = csr(&name, signer, "admin", &[], &request(node), usages);
            h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &approved(request))
                .await;
        }
    }
    h.settle().await;
    for (kind, ..) in kinds {
        assert!(outcome(&h, &format!("{kind}-free")).await.0.is_some());
        for (node, reason) in [("taken", Some("NodeKeyMismatch")), ("unreadable", None)] {
            let csr: CertificateSigningRequest = h
                .get(&CERTIFICATE_SIGNING_REQUESTS, "", &format!("{kind}-{node}"))
                .await;
            assert!(certificates::certificate(&csr).is_empty(), "{kind} {node}");
            let failed = certificates::conditions(&csr)
                .iter()
                .find(|condition| condition.type_ == "Failed");
            assert_eq!(
                failed.and_then(|failed| failed.reason.as_deref()),
                reason,
                "{kind} {node}"
            );
        }
    }
    let bound = nodes.bound.lock().unwrap().clone();
    assert!(bound.iter().all(|(node, _)| node == "free"), "{bound:?}");
    for role in [KeyRole::Client, KeyRole::Network, KeyRole::Serving] {
        assert!(bound.iter().any(|(_, bound)| *bound == role), "{role:?}");
    }
    h.stop().await;
}
