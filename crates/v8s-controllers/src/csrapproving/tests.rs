use std::sync::Mutex;
use std::time::Duration;

use serde_json::{Value, json};

use super::*;
use crate::certificates::testing::{
    CLIENT_USAGES, FakeNodes, FakePki, SERVING_USAGES, csr, node_request,
};
use crate::framework::testing::Harness;

const BOOTSTRAPPER: &str = "system:bootstrap:abcdef";
const BOOTSTRAPPERS: &[&str] = &["system:bootstrappers", "system:authenticated"];
const NODES: &[&str] = &["system:nodes", "system:authenticated"];

fn start() -> Harness {
    start_with(FakeNodes::default())
}

fn start_with(identities: FakeNodes) -> Harness {
    let mut h = Harness::new();
    let reserved = vec!["kubernetes".to_owned(), "10.43.0.1".to_owned()];
    h.start(CsrApprovingController::new(
        &h.ctx,
        Arc::new(FakePki),
        Arc::new(identities),
        reserved,
    ));
    h
}

/// Grants the listed (user, subresource) pairs and records every review asked for.
fn grant(h: &Harness, granted: &'static [(&'static str, &'static str)]) -> Arc<Mutex<Vec<Value>>> {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let record = asked.clone();
    h.allow_access(move |spec| {
        record.lock().unwrap().push(spec.clone());
        let attributes = &spec["resourceAttributes"];
        granted.iter().any(|(user, subresource)| {
            spec["user"] == *user && attributes["subresource"] == *subresource
        })
    });
    asked
}

async fn approval(h: &Harness, name: &str) -> Option<String> {
    let csr: CertificateSigningRequest = h.get(&CERTIFICATE_SIGNING_REQUESTS, "", name).await;
    let conditions = certificates::conditions(&csr);
    assert!(conditions.len() <= 1, "{conditions:?}");
    conditions.first().map(|condition| {
        assert_eq!(condition.type_, "Approved");
        assert_eq!(condition.status, "True");
        assert_eq!(condition.reason.as_deref(), Some("AutoApproved"));
        condition.message.clone().unwrap()
    })
}

#[tokio::test(start_paused = true)]
async fn a_bootstrapper_is_denied_the_identity_of_a_registered_node() {
    let h = start();
    grant(&h, &[(BOOTSTRAPPER, "nodeclient")]);
    h.create(&crate::framework::resource::NODES, "", &node("n1", &[]))
        .await;
    h.settle().await;
    let request = csr(
        "node-csr-taken",
        KUBE_APISERVER_CLIENT_KUBELET,
        BOOTSTRAPPER,
        BOOTSTRAPPERS,
        &node_request("n1"),
        CLIENT_USAGES,
    );
    h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &request).await;
    h.settle().await;
    let stored: CertificateSigningRequest = h
        .get(&CERTIFICATE_SIGNING_REQUESTS, "", "node-csr-taken")
        .await;
    let conditions = certificates::conditions(&stored);
    assert_eq!(conditions.len(), 1, "{conditions:?}");
    assert_eq!(conditions[0].type_, "Denied");
    assert_eq!(conditions[0].reason.as_deref(), Some("NodeExists"));
}

#[tokio::test(start_paused = true)]
async fn a_bootstrapper_gets_a_node_client_certificate_approved() {
    let h = start();
    let asked = grant(&h, &[(BOOTSTRAPPER, "nodeclient")]);
    let mut request = csr(
        "node-csr-1",
        KUBE_APISERVER_CLIENT_KUBELET,
        BOOTSTRAPPER,
        BOOTSTRAPPERS,
        &node_request("n1"),
        CLIENT_USAGES,
    );
    request["spec"]["uid"] = json!("uid-1");
    request["spec"]["extra"] = json!({"scopes": ["a", "b"]});
    h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &request).await;
    h.settle().await;
    assert_eq!(
        approval(&h, "node-csr-1").await.as_deref(),
        Some("Auto approving kubelet client certificate after SubjectAccessReview.")
    );
    assert_eq!(
        *asked.lock().unwrap(),
        [json!({
            "user": BOOTSTRAPPER, "uid": "uid-1", "groups": BOOTSTRAPPERS,
            "extra": {"scopes": ["a", "b"]},
            "resourceAttributes": {
                "group": "certificates.k8s.io", "resource": "certificatesigningrequests",
                "verb": "create", "subresource": "nodeclient", "version": "*",
            },
        })]
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_node_gets_its_own_renewal_approved() {
    let h = start();
    let asked = grant(
        &h,
        &[
            ("system:node:n1", "selfnodeclient"),
            ("system:node:n3", "nodeclient"),
        ],
    );
    let renewal = |name: &str, user: &str, node: &str| {
        csr(
            name,
            KUBE_APISERVER_CLIENT_KUBELET,
            user,
            NODES,
            &node_request(node),
            CLIENT_USAGES,
        )
    };
    h.create(
        &CERTIFICATE_SIGNING_REQUESTS,
        "",
        &renewal("own", "system:node:n1", "n1"),
    )
    .await;
    // A node asking for another node's identity is not renewing.
    h.create(
        &CERTIFICATE_SIGNING_REQUESTS,
        "",
        &renewal("other", "system:node:n1", "n2"),
    )
    .await;
    // Without the permission to renew, the one to bootstrap still counts.
    h.create(
        &CERTIFICATE_SIGNING_REQUESTS,
        "",
        &renewal("fallback", "system:node:n3", "n3"),
    )
    .await;
    h.settle().await;
    assert_eq!(
        approval(&h, "own").await.as_deref(),
        Some("Auto approving self kubelet client certificate after SubjectAccessReview.")
    );
    assert_eq!(approval(&h, "other").await, None);
    assert_eq!(
        approval(&h, "fallback").await.as_deref(),
        Some("Auto approving kubelet client certificate after SubjectAccessReview.")
    );
    let subresources = |user: &str| -> Vec<String> {
        asked
            .lock()
            .unwrap()
            .iter()
            .filter(|spec| spec["user"] == user)
            .map(|spec| {
                spec["resourceAttributes"]["subresource"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect()
    };
    assert_eq!(
        subresources("system:node:n3")[..2],
        ["selfnodeclient", "nodeclient"]
    );
    assert!(subresources("system:node:n1").contains(&"selfnodeclient".to_owned()));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_request_is_approved_once_the_permission_is_granted() {
    let h = start();
    grant(&h, &[]);
    let request = csr(
        "node-csr-1",
        KUBE_APISERVER_CLIENT_KUBELET,
        BOOTSTRAPPER,
        BOOTSTRAPPERS,
        &node_request("n1"),
        CLIENT_USAGES,
    );
    h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &request).await;
    h.settle().await;
    assert_eq!(approval(&h, "node-csr-1").await, None);
    grant(&h, &[(BOOTSTRAPPER, "nodeclient")]);
    h.advance(Duration::from_secs(1200)).await;
    assert!(approval(&h, "node-csr-1").await.is_some());
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn what_is_not_a_kubelet_client_request_is_not_reviewed() {
    let h = start();
    let asked = grant(
        &h,
        &[
            (BOOTSTRAPPER, "nodeclient"),
            (BOOTSTRAPPER, "selfnodeclient"),
        ],
    );
    let good = node_request("n1");
    let mut wrong_organization = good.clone();
    wrong_organization.organizations = vec!["system:masters".to_owned()];
    let mut wrong_name = good.clone();
    wrong_name.common_name = "admin".to_owned();
    let mut with_names = good.clone();
    with_names.dns_names = vec!["n1".to_owned()];
    let cases = [
        (
            "signer",
            "kubernetes.io/kube-apiserver-client",
            &good,
            CLIENT_USAGES,
        ),
        (
            "legacy",
            "kubernetes.io/legacy-unknown",
            &good,
            CLIENT_USAGES,
        ),
        (
            "organization",
            KUBE_APISERVER_CLIENT_KUBELET,
            &wrong_organization,
            CLIENT_USAGES,
        ),
        (
            "name",
            KUBE_APISERVER_CLIENT_KUBELET,
            &wrong_name,
            CLIENT_USAGES,
        ),
        (
            "names",
            KUBE_APISERVER_CLIENT_KUBELET,
            &with_names,
            CLIENT_USAGES,
        ),
        (
            "usages",
            KUBE_APISERVER_CLIENT_KUBELET,
            &good,
            SERVING_USAGES,
        ),
    ];
    for (name, signer, request, usages) in cases {
        let request = csr(name, signer, BOOTSTRAPPER, BOOTSTRAPPERS, request, usages);
        h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &request).await;
    }
    // Decided or issued requests are left alone too.
    for (name, status) in [
        (
            "approved",
            json!({"conditions": [{"type": "Approved", "status": "True"}]}),
        ),
        (
            "denied",
            json!({"conditions": [{"type": "Denied", "status": "True"}]}),
        ),
        ("issued", json!({"certificate": "Y2VydA=="})),
    ] {
        let mut request = csr(
            name,
            KUBE_APISERVER_CLIENT_KUBELET,
            BOOTSTRAPPER,
            BOOTSTRAPPERS,
            &good,
            CLIENT_USAGES,
        );
        request["status"] = status.clone();
        h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &request).await;
    }
    h.settle().await;
    assert!(asked.lock().unwrap().is_empty());
    for (name, ..) in cases {
        assert_eq!(approval(&h, name).await, None, "{name}");
    }
    let denied: Value = h.get(&CERTIFICATE_SIGNING_REQUESTS, "", "denied").await;
    assert_eq!(denied["status"]["conditions"].as_array().unwrap().len(), 1);
    h.stop().await;
}

fn node(name: &str, addresses: &[(&str, &str)]) -> Value {
    let addresses: Vec<Value> = addresses
        .iter()
        .map(|(kind, address)| json!({"type": kind, "address": address}))
        .collect();
    json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": name},
           "status": {"addresses": addresses}})
}

fn serving_request(node: &str, dns: &[&str], ips: &[&str]) -> Request {
    Request {
        dns_names: dns.iter().map(ToString::to_string).collect(),
        ip_addresses: ips.iter().map(|ip| ip.parse().unwrap()).collect(),
        ..node_request(node)
    }
}

#[test]
fn serving_names_must_be_the_nodes_own_and_nobody_elses() {
    let names = |name: &str, addresses: &[(&str, &str)]| NodeNames {
        name: name.to_owned(),
        addresses: addresses
            .iter()
            .map(|(kind, address)| NodeAddress {
                kind: (*kind).to_owned(),
                address: (*address).to_owned(),
            })
            .collect(),
    };
    let nodes = [
        names(
            "n1",
            &[
                ("InternalIP", "10.0.0.1"),
                ("ExternalIP", "2001:db8::1"),
                ("Hostname", "n1.example"),
                ("InternalDNS", "n1.internal"),
                // Claims that must not help.
                ("Hostname", "n2"),
                ("InternalIP", "10.0.0.2"),
                ("InternalIP", "10.43.0.1"),
                ("Hostname", "kubernetes"),
                ("InternalIP", "10.9.9.9"),
                ("ExternalDNS", "*.default.svc"),
                ("ExternalDNS", "*.example.org"),
                ("ExternalDNS", "API.example.org"),
                ("ExternalDNS", "api.example.org"),
                ("ExternalDNS", "api.example.org."),
                ("InternalIP", "192.0.2.1"),
            ],
        ),
        names(
            "n2",
            &[("InternalIP", "10.0.0.2"), ("Hostname", "10.9.9.9")],
        ),
    ];
    let reserved = ["kubernetes", "10.43.0.1", "API.Example.org", "192.0.2.1"].map(str::to_owned);
    let check = |dns: &[&str], ips: &[&str]| {
        let request = serving_request("n1", dns, ips);
        serving_names_are_the_nodes("n1", &request, &nodes, &[], &reserved)
    };
    assert_eq!(check(&["n1"], &[]), Ok(()));
    assert_eq!(
        check(
            &["n1", "n1.example", "n1.internal"],
            &["10.0.0.1", "2001:db8:0::1"]
        ),
        Ok(())
    );
    assert_eq!(check(&[], &["10.0.0.1"]), Ok(()));

    for (dns, ips, expected) in [
        (&["n3"][..], &[][..], "not a name of node"),
        (&["n1", "evil.example"], &[], "not a name of node"),
        (&[], &["10.0.0.3"], "not an address of node"),
        // An address is not a DNS name and the other way round.
        (&["10.0.0.1"], &[], "not a host name"),
        // What a client matches more broadly, or in another case, than it is written.
        (&["*.default.svc"], &[], "not a host name"),
        (&["*.example.org"], &[], "not a host name"),
        (&["API.example.org"], &[], "not a host name"),
        (&["api.example.org."], &[], "not a host name"),
        (&["api.example.org"], &[], "name of the API server"),
        (&[], &["192.0.2.1"], "name of the API server"),
        (&[], &["::ffff:192.0.2.1"], "name of the API server"),
        (&["n2"], &[], "belongs to node \"n2\""),
        (&[], &["10.0.0.2"], "belongs to node \"n2\""),
        (&[], &["10.9.9.9"], "belongs to node \"n2\""),
        (&["kubernetes"], &[], "name of the API server"),
        (&[], &["10.43.0.1"], "name of the API server"),
    ] {
        let error = check(dns, ips).unwrap_err();
        assert!(error.contains(expected), "{dns:?} {ips:?}: {error}");
    }
    let unregistered = serving_names_are_the_nodes(
        "n9",
        &serving_request("n9", &["n9"], &[]),
        &nodes,
        &[],
        &reserved,
    );
    assert!(unregistered.unwrap_err().contains("not registered"));

    // What it holds stays its own when another reports it, but never another's name.
    let holds = ["n1", "::ffff:10.0.0.2", "n2", "kubernetes"].map(str::to_owned);
    let renew = |dns: &[&str], ips: &[&str]| {
        let request = serving_request("n1", dns, ips);
        serving_names_are_the_nodes("n1", &request, &nodes, &holds, &reserved)
    };
    assert_eq!(renew(&["n1"], &["10.0.0.2"]), Ok(()));
    assert!(renew(&[], &["10.9.9.9"]).is_err());
    assert!(renew(&["n2"], &[]).unwrap_err().contains("node \"n2\""));
    assert!(renew(&["kubernetes"], &[]).is_err());
}

#[tokio::test(start_paused = true)]
async fn a_node_keeps_the_address_it_serves_under_when_another_reports_it() {
    let h = start_with(FakeNodes {
        fitting: vec!["n1", "n2"],
        serving: Some(("n1", vec!["n1".to_owned(), "10.0.0.1".to_owned()])),
        ..FakeNodes::default()
    });
    grant(&h, &[]);
    for name in ["n1", "n2"] {
        let reported = node(name, &[("InternalIP", "10.0.0.1")]);
        h.create(&crate::framework::resource::NODES, "", &reported)
            .await;
    }
    for name in ["n1", "n2"] {
        let request = csr(
            &format!("of-{name}"),
            KUBELET_SERVING,
            &format!("system:node:{name}"),
            NODES,
            &serving_request(name, &[name], &["10.0.0.1"]),
            SERVING_USAGES,
        );
        h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &request).await;
    }
    h.settle().await;
    assert!(approval(&h, "of-n1").await.is_some());
    assert_eq!(approval(&h, "of-n2").await, None);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_node_gets_a_serving_certificate_for_its_own_names_only() {
    let h = start();
    let asked = grant(&h, &[]);
    h.create(
        &crate::framework::resource::NODES,
        "",
        &node("n1", &[("InternalIP", "10.0.0.1"), ("Hostname", "n1")]),
    )
    .await;
    h.create(
        &crate::framework::resource::NODES,
        "",
        &node("n2", &[("InternalIP", "10.0.0.2")]),
    )
    .await;
    let own = serving_request("n1", &["n1"], &["10.0.0.1"]);
    let cases = [
        (
            "own",
            "system:node:n1",
            NODES,
            own.clone(),
            SERVING_USAGES,
            true,
        ),
        (
            "with-rsa",
            "system:node:n1",
            NODES,
            own.clone(),
            &["digital signature", "key encipherment", "server auth"][..],
            true,
        ),
        (
            "foreign-name",
            "system:node:n1",
            NODES,
            serving_request("n1", &["n2"], &[]),
            SERVING_USAGES,
            false,
        ),
        (
            "foreign-address",
            "system:node:n1",
            NODES,
            serving_request("n1", &[], &["10.0.0.2"]),
            SERVING_USAGES,
            false,
        ),
        (
            "unknown-address",
            "system:node:n1",
            NODES,
            serving_request("n1", &[], &["10.0.0.9"]),
            SERVING_USAGES,
            false,
        ),
        (
            "for-another",
            "system:node:n2",
            NODES,
            own.clone(),
            SERVING_USAGES,
            false,
        ),
        (
            "bootstrapper",
            BOOTSTRAPPER,
            BOOTSTRAPPERS,
            own.clone(),
            SERVING_USAGES,
            false,
        ),
        (
            "no-group",
            "system:node:n1",
            &["system:authenticated"][..],
            own.clone(),
            SERVING_USAGES,
            false,
        ),
        (
            "client-usages",
            "system:node:n1",
            NODES,
            own.clone(),
            CLIENT_USAGES,
            false,
        ),
        (
            "unregistered",
            "system:node:n3",
            NODES,
            serving_request("n3", &["n3"], &[]),
            SERVING_USAGES,
            false,
        ),
    ];
    for (name, user, groups, request, usages, _) in &cases {
        let request = csr(name, KUBELET_SERVING, user, groups, request, usages);
        h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &request).await;
    }
    h.settle().await;
    for (name, .., approved) in &cases {
        let message = approval(&h, name).await;
        assert_eq!(message.is_some(), *approved, "{name}: {message:?}");
    }
    assert!(asked.lock().unwrap().is_empty());

    // The node registers, and its waiting request is looked at again.
    h.create(&crate::framework::resource::NODES, "", &node("n3", &[]))
        .await;
    h.settle().await;
    assert!(approval(&h, "unregistered").await.is_some());
    h.stop().await;
}

fn network_request(node: &str) -> Request {
    Request {
        common_name: format!("system:node-network:{node}"),
        organizations: vec!["system:node-networks".to_owned()],
        ..Request::default()
    }
}

#[tokio::test]
async fn a_node_gets_the_network_identity_of_its_own_name_only() {
    let h = start();
    let asked = grant(&h, &[]);
    let own = network_request("n1");
    let cases = [
        (
            "own",
            "system:node:n1",
            NODES,
            own.clone(),
            CLIENT_USAGES,
            true,
        ),
        (
            "of-another-node",
            "system:node:n2",
            NODES,
            own.clone(),
            CLIENT_USAGES,
            false,
        ),
        (
            "bootstrapper",
            BOOTSTRAPPER,
            BOOTSTRAPPERS,
            own.clone(),
            CLIENT_USAGES,
            false,
        ),
        (
            "network-identity-itself",
            "system:node-network:n1",
            &["system:node-networks", "system:authenticated"][..],
            own.clone(),
            CLIENT_USAGES,
            false,
        ),
        (
            "no-group",
            "system:node:n1",
            &["system:authenticated"][..],
            own.clone(),
            CLIENT_USAGES,
            false,
        ),
        (
            "nameless",
            "system:node:",
            NODES,
            network_request(""),
            CLIENT_USAGES,
            false,
        ),
        (
            "other-group",
            "system:node:n1",
            NODES,
            Request {
                organizations: vec!["system:masters".to_owned()],
                ..own.clone()
            },
            CLIENT_USAGES,
            false,
        ),
        (
            "second-group",
            "system:node:n1",
            NODES,
            Request {
                organizations: vec!["system:node-networks".to_owned(), "system:nodes".to_owned()],
                ..own.clone()
            },
            CLIENT_USAGES,
            false,
        ),
        (
            "with-a-name",
            "system:node:n1",
            NODES,
            Request {
                dns_names: vec!["n1".to_owned()],
                ..own.clone()
            },
            CLIENT_USAGES,
            false,
        ),
        (
            "serving-usages",
            "system:node:n1",
            NODES,
            own.clone(),
            SERVING_USAGES,
            false,
        ),
    ];
    for (name, user, groups, request, usages, _) in &cases {
        let request = csr(name, NODE_NETWORK_CLIENT, user, groups, request, usages);
        h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &request).await;
    }
    // The node's own certificate is not to be had under the network signer's rule.
    let node_subject = csr(
        "node-subject",
        NODE_NETWORK_CLIENT,
        "system:node:n1",
        NODES,
        &node_request("n1"),
        CLIENT_USAGES,
    );
    h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &node_subject)
        .await;
    h.settle().await;
    for (name, .., approved) in &cases {
        let message = approval(&h, name).await;
        assert_eq!(message.is_some(), *approved, "{name}: {message:?}");
    }
    assert!(approval(&h, "node-subject").await.is_none());
    assert!(asked.lock().unwrap().is_empty());
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_node_with_two_addresses_gets_both_into_its_serving_certificate() {
    let h = start();
    let asked = grant(&h, &[]);
    let addresses = [
        ("InternalIP", "10.0.0.1"),
        ("InternalIP", "fd00::1"),
        ("Hostname", "n1"),
    ];
    h.create(
        &crate::framework::resource::NODES,
        "",
        &node("n1", &addresses),
    )
    .await;
    let cases = [
        ("both", &["10.0.0.1", "fd00::1"][..], true),
        ("second-only", &["fd00::1"][..], true),
        (
            "and-a-third",
            &["10.0.0.1", "fd00::1", "fd00::2"][..],
            false,
        ),
    ];
    for (name, ips, _) in &cases {
        let request = serving_request("n1", &["n1"], ips);
        let request = csr(
            name,
            KUBELET_SERVING,
            "system:node:n1",
            NODES,
            &request,
            SERVING_USAGES,
        );
        h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &request).await;
    }
    h.settle().await;
    for (name, _, approved) in &cases {
        let message = approval(&h, name).await;
        assert_eq!(message.is_some(), *approved, "{name}: {message:?}");
    }
    assert!(asked.lock().unwrap().is_empty());
    h.stop().await;
}

/// The one condition of a request, as its type and reason.
async fn decision(h: &Harness, name: &str) -> Option<(String, String)> {
    let csr: CertificateSigningRequest = h.get(&CERTIFICATE_SIGNING_REQUESTS, "", name).await;
    let conditions = certificates::conditions(&csr);
    assert!(conditions.len() <= 1, "{conditions:?}");
    let condition = conditions.first()?;
    Some((
        condition.type_.clone(),
        condition.reason.clone().unwrap_or_default(),
    ))
}

fn denied(reason: &str) -> Option<(String, String)> {
    Some(("Denied".to_owned(), reason.to_owned()))
}

fn approved() -> Option<(String, String)> {
    Some(("Approved".to_owned(), "AutoApproved".to_owned()))
}

#[tokio::test(start_paused = true)]
async fn a_name_that_belongs_to_another_key_is_denied_and_said_so() {
    // Neither has a Node: nothing else in the cluster shows whose the names are.
    let h = start_with(FakeNodes {
        refused: vec!["taken"],
        ..FakeNodes::default()
    });
    grant(&h, &[(BOOTSTRAPPER, "nodeclient")]);
    for node in ["taken", "free", "unreadable"] {
        let request = csr(
            node,
            KUBE_APISERVER_CLIENT_KUBELET,
            BOOTSTRAPPER,
            BOOTSTRAPPERS,
            &node_request(node),
            CLIENT_USAGES,
        );
        h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &request).await;
    }
    h.settle().await;
    assert_eq!(decision(&h, "taken").await, denied("NodeKeyMismatch"));
    assert_eq!(decision(&h, "free").await, approved());
    assert_eq!(decision(&h, "unreadable").await, None);
    let events = h.events().await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].0, "NodeKeyMismatch");
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_revoked_node_renews_nothing() {
    let h = start_with(FakeNodes {
        refused: vec!["n1"],
        ..FakeNodes::default()
    });
    grant(&h, &[("system:node:n1", "selfnodeclient")]);
    h.create(
        &crate::framework::resource::NODES,
        "",
        &node("n1", &[("InternalIP", "10.0.0.1")]),
    )
    .await;
    let network = Request {
        common_name: "system:node-network:n1".to_owned(),
        organizations: vec!["system:node-networks".to_owned()],
        ..Request::default()
    };
    let cases = [
        (
            "client",
            KUBE_APISERVER_CLIENT_KUBELET,
            node_request("n1"),
            CLIENT_USAGES,
        ),
        ("network", NODE_NETWORK_CLIENT, network, CLIENT_USAGES),
        (
            "serving",
            KUBELET_SERVING,
            serving_request("n1", &["n1"], &["10.0.0.1"]),
            SERVING_USAGES,
        ),
    ];
    for (name, signer, request, usages) in &cases {
        let request = csr(name, signer, "system:node:n1", NODES, request, usages);
        h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &request).await;
    }
    h.settle().await;
    for (name, ..) in &cases {
        assert_eq!(
            decision(&h, name).await,
            denied("NodeKeyMismatch"),
            "{name}"
        );
    }
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_allowed_name_is_given_to_the_next_machine_though_its_node_exists() {
    let h = start_with(FakeNodes {
        fitting: vec!["n1"],
        ..FakeNodes::default()
    });
    grant(&h, &[(BOOTSTRAPPER, "nodeclient")]);
    h.create(&crate::framework::resource::NODES, "", &node("n1", &[]))
        .await;
    let request = csr(
        "again",
        KUBE_APISERVER_CLIENT_KUBELET,
        BOOTSTRAPPER,
        BOOTSTRAPPERS,
        &node_request("n1"),
        CLIENT_USAGES,
    );
    h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &request).await;
    h.settle().await;
    assert_eq!(decision(&h, "again").await, approved());
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_token_for_certain_nodes_lets_no_other_in() {
    let h = start();
    grant(&h, &[(BOOTSTRAPPER, "nodeclient")]);
    for (name, node, extra) in [
        (
            "own",
            "n1",
            json!({"vibernetes.io/node-names": ["n0", "n1"]}),
        ),
        (
            "other",
            "n2",
            json!({"vibernetes.io/node-names": ["n0", "n1"]}),
        ),
        ("none", "n3", json!({"vibernetes.io/node-names": []})),
        ("any", "n4", json!({})),
    ] {
        let mut request = csr(
            name,
            KUBE_APISERVER_CLIENT_KUBELET,
            BOOTSTRAPPER,
            BOOTSTRAPPERS,
            &node_request(node),
            CLIENT_USAGES,
        );
        request["spec"]["extra"] = extra;
        h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &request).await;
    }
    h.settle().await;
    assert_eq!(decision(&h, "own").await, approved());
    assert_eq!(decision(&h, "other").await, denied("NodeNameNotAllowed"));
    assert_eq!(decision(&h, "none").await, denied("NodeNameNotAllowed"));
    assert_eq!(decision(&h, "any").await, approved());
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn no_node_serves_under_a_name_of_any_server() {
    let h = start_with(FakeNodes {
        servers: vec!["api.example.org".to_owned(), "10.0.0.8".to_owned()],
        ..FakeNodes::default()
    });
    h.create(
        &crate::framework::resource::NODES,
        "",
        &node(
            "n1",
            &[
                ("InternalIP", "10.0.0.1"),
                ("InternalIP", "10.0.0.8"),
                ("ExternalDNS", "api.example.org"),
            ],
        ),
    )
    .await;
    for (name, dns, ips) in [
        ("own", &["n1"][..], &["10.0.0.1"][..]),
        ("name", &["api.example.org"], &[]),
        ("address", &["n1"], &["10.0.0.8"]),
    ] {
        let request = csr(
            name,
            KUBELET_SERVING,
            "system:node:n1",
            NODES,
            &serving_request("n1", dns, ips),
            SERVING_USAGES,
        );
        h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &request).await;
    }
    h.settle().await;
    assert_eq!(decision(&h, "own").await, approved());
    assert_eq!(decision(&h, "name").await, None);
    assert_eq!(decision(&h, "address").await, None);
    h.stop().await;
}
