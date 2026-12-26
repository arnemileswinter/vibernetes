#![allow(clippy::unwrap_used, reason = "test code")]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use common::{Fault, TempDir, TestServer};
use http::Method;
use serde_json::{Value, json};
use v8s_api::client::fake::FakeClient;
use v8s_api::client::{Client, ListOptions, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_apiserver::pki::{CaPin, Pki};
use v8s_client::{Join, JoinError, JoinToken, Server};

const TOKEN: &str = "abcdef.0123456789abcdef";

fn requests() -> ResourceScope {
    ResourceScope::all(GroupVersionResource::from_static(
        "certificates.k8s.io",
        "v1",
        "certificatesigningrequests",
    ))
}

/// What the cluster does with a request it finds.
#[derive(Clone, Copy, PartialEq)]
enum Decision {
    Sign,
    /// Sign as if it were this much earlier, so that the certificate is soon due.
    SignBackdated(Duration),
    Deny,
    /// Issue a valid certificate for another key.
    SignAnother,
    Wait,
}

struct Cluster {
    server: TestServer,
    decision: Arc<Mutex<Decision>>,
    dir: TempDir,
}

async fn pending(fake: &FakeClient) -> Vec<Value> {
    let list = fake
        .list(&requests(), &ListOptions::default())
        .await
        .unwrap();
    list.items
        .iter()
        .map(|item| item.decode::<Value>().unwrap())
        .filter(|csr| {
            csr["status"]["certificate"].is_null() && csr["status"]["conditions"].is_null()
        })
        .collect()
}

/// Approver and signer in one: decides every request it finds.
async fn decide(fake: Arc<FakeClient>, pki: Pki, decision: Arc<Mutex<Decision>>) {
    let another = common::pki(&TempDir::new());
    loop {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let decision = *decision.lock().unwrap();
        if decision == Decision::Wait {
            continue;
        }
        for mut csr in pending(&fake).await {
            let request = STANDARD
                .decode(csr["spec"]["request"].as_str().unwrap())
                .unwrap();
            let usages: Vec<String> =
                serde_json::from_value(csr["spec"]["usages"].clone()).unwrap();
            let sign = |pki: &Pki, request: &[u8], backdate: Duration| {
                let ttl = Duration::from_secs(600);
                let pem = pki
                    .sign_request(request, &usages, ttl, SystemTime::now() - backdate)
                    .unwrap();
                STANDARD.encode(pem)
            };
            csr["status"] = match decision {
                Decision::Sign => json!({"certificate": sign(&pki, &request, Duration::ZERO)}),
                Decision::SignBackdated(by) => json!({"certificate": sign(&pki, &request, by)}),
                Decision::SignAnother => {
                    json!({"certificate": sign(&another, &request, Duration::ZERO)})
                }
                Decision::Deny => json!({"conditions": [
                    {"type": "Denied", "status": "True", "message": "not this one"}]}),
                Decision::Wait => continue,
            };
            let name = csr["metadata"]["name"].as_str().unwrap().to_owned();
            let target = requests().object(name).subresource("status");
            fake.update(
                &target,
                Bytes::from(csr.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
        }
    }
}

impl Cluster {
    async fn start(decision: Decision) -> Self {
        let server = TestServer::start().await;
        let decision = Arc::new(Mutex::new(decision));
        let pki = common::pki_at(&server);
        for (name, authority) in [
            (
                "kubernetes.io:kube-apiserver-serving:authorities",
                pki.server_ca(),
            ),
            (
                "kubernetes.io:kubelet-serving:authorities",
                pki.kubelet_ca(),
            ),
            (
                "vibernetes.io:kube-apiserver-client:authorities",
                pki.client_ca(),
            ),
        ] {
            let bundle = json!({
                "apiVersion": "certificates.k8s.io/v1",
                "kind": "ClusterTrustBundle",
                "metadata": {"name": name},
                "spec": {"trustBundle": authority.trust_pem()},
            });
            let bundles = ResourceScope::all(GroupVersionResource::from_static(
                "certificates.k8s.io",
                "v1",
                "clustertrustbundles",
            ));
            server
                .api
                .fake
                .create(
                    &bundles,
                    Bytes::from(bundle.to_string()),
                    &WriteOptions::default(),
                )
                .await
                .unwrap();
        }
        tokio::spawn(decide(server.api.fake.clone(), pki, decision.clone()));
        Self {
            server,
            decision,
            dir: TempDir::new(),
        }
    }

    fn pin(&self) -> CaPin {
        CaPin::of(self.server.pki.server_ca().certificate()).unwrap()
    }

    fn state(&self) -> std::path::PathBuf {
        self.dir.0.join("agent")
    }

    fn join(&self, token: Option<&str>, pin: Option<CaPin>) -> Join {
        Join {
            servers: vec![Server::parse(&self.server.url(), None).unwrap()],
            node_name: "n1".to_owned(),
            node_ips: vec!["192.0.2.1".parse().unwrap()],
            dir: self.state(),
            token: token.map(|text| JoinToken::parse(text).unwrap()),
            token_file: None,
            pin,
            ca_file: None,
        }
    }

    /// The requests the server saw: who made them, with a token or not, and what for.
    fn seen(&self) -> Vec<(Option<String>, bool, Method, String)> {
        self.server
            .api
            .seen()
            .into_iter()
            .map(|seen| {
                let token = !seen.header("authorization").is_empty();
                (seen.peer, token, seen.method, seen.target)
            })
            .collect()
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

const CSRS: &str = "/apis/certificates.k8s.io/v1/certificatesigningrequests";
const BUNDLES: &str = "/apis/certificates.k8s.io/v1/clustertrustbundles/";

#[tokio::test]
async fn a_node_joins_with_a_token_and_the_pin_of_the_authority() {
    let cluster = Cluster::start(Decision::Sign).await;
    let token_file = format!("{TOKEN}\n{}\n", cluster.pin());
    let mut join = cluster.join(None, None);
    join.token = Some(JoinToken::parse(&token_file).unwrap());
    let joined = join.run().await.unwrap();

    let state = cluster.state();
    assert_eq!(mode(&state), 0o700);
    for file in ["client.pem", "ca.crt", "client-ca.crt"] {
        assert_eq!(mode(&state.join(file)), 0o600, "{file}");
    }
    assert!(!state.join("client.key.pending").exists());
    assert_eq!(joined.authority_file, state.join("ca.crt"));
    let pki = &cluster.server.pki;
    assert_eq!(
        std::fs::read_to_string(state.join("client-ca.crt")).unwrap(),
        pki.client_ca().trust_pem()
    );
    assert_eq!(
        joined.rotation.client_trust().borrow().certificates(),
        pki.client_ca().trust().certificates()
    );
    let stored = std::fs::read_to_string(state.join("client.pem")).unwrap();
    assert!(stored.contains("BEGIN PRIVATE KEY") && stored.contains("BEGIN CERTIFICATE"));

    // The token went out with the request for the certificate and with nothing after
    // it: the authorities were asked for as the node.
    let seen = cluster.seen();
    assert_eq!(seen[0], (None, true, Method::POST, CSRS.to_owned()));
    let as_node = seen.iter().position(|(peer, ..)| peer.is_some()).unwrap();
    assert!(
        seen[..as_node]
            .iter()
            .all(|(peer, token, _, target)| peer.is_none() && *token && target.starts_with(CSRS))
    );
    // As the node, with its certificate: the authorities, and its network identity.
    let bundles = |target: &String| target.starts_with(BUNDLES);
    assert_eq!(
        seen[as_node..]
            .iter()
            .filter(|(_, _, method, target)| *method == Method::GET && bundles(target))
            .count(),
        2
    );
    assert!(seen[as_node..].iter().all(|(peer, token, _, target)| {
        peer.as_deref() == Some("system:node:n1")
            && !token
            && (bundles(target) || target.starts_with(CSRS))
    }));
    joined
        .client
        .list(&requests(), &ListOptions::default())
        .await
        .unwrap();
    let last = cluster.seen().pop().unwrap();
    assert_eq!((last.0.as_deref(), last.1), (Some("system:node:n1"), false));
    joined
        .network_client
        .list(&requests(), &ListOptions::default())
        .await
        .unwrap();
    let last = cluster.seen().pop().unwrap();
    assert_eq!(
        (last.0.as_deref(), last.1),
        (Some("system:node-network:n1"), false)
    );
    assert_eq!(mode(&state.join("network.pem")), 0o600);

    let all = cluster
        .server
        .api
        .fake
        .list(&requests(), &ListOptions::default())
        .await
        .unwrap();
    let of_signer = |signer: &str| {
        all.items
            .iter()
            .map(|item| item.decode::<Value>().unwrap())
            .find(|csr| csr["spec"]["signerName"] == signer)
            .unwrap()
    };
    let network = of_signer("vibernetes.io/node-network-client");
    let request = STANDARD
        .decode(network["spec"]["request"].as_str().unwrap())
        .unwrap();
    let request = v8s_apiserver::pki::inspect_request(&request).unwrap();
    assert_eq!(
        request.common_name.as_deref(),
        Some("system:node-network:n1")
    );
    assert_eq!(request.organizations, ["system:node-networks"]);
    let csr = of_signer("kubernetes.io/kube-apiserver-client-kubelet");
    assert_eq!(
        csr["spec"]["signerName"],
        "kubernetes.io/kube-apiserver-client-kubelet"
    );
    assert_eq!(
        csr["spec"]["usages"],
        json!(["digital signature", "client auth"])
    );
    assert!(
        csr["metadata"]["name"]
            .as_str()
            .unwrap()
            .starts_with("node-csr-")
    );

    // Coming back needs neither token nor pin, and nothing of the cluster: the node
    // starts with what it kept, whether or not a server answers.
    let before = cluster.seen().len();
    let again = cluster.join(None, None).run().await.unwrap();
    assert_eq!(cluster.seen().len(), before);
    assert_eq!(
        again.rotation.client_trust().borrow().certificates(),
        pki.client_ca().trust().certificates()
    );
    again
        .client
        .list(&requests(), &ListOptions::default())
        .await
        .unwrap();
    assert_eq!(
        cluster.seen().pop().unwrap().0.as_deref(),
        Some("system:node:n1")
    );
}

#[tokio::test]
async fn a_member_learns_of_a_new_server_authority_and_outlives_its_pin() {
    let cluster = Cluster::start(Decision::Sign).await;
    cluster
        .join(Some(TOKEN), Some(cluster.pin()))
        .run()
        .await
        .unwrap();
    let state = cluster.state();
    let pki = &cluster.server.pki;
    assert_eq!(
        std::fs::read_to_string(state.join("ca.crt")).unwrap(),
        pki.server_ca().trust_pem()
    );

    // The cluster announces a second server authority.
    let next = common::pki(&TempDir::new());
    let both = pki.server_ca().trust_pem() + &next.server_ca().trust_pem();
    let name = "kubernetes.io:kube-apiserver-serving:authorities";
    let bundles = ResourceScope::all(GroupVersionResource::from_static(
        "certificates.k8s.io",
        "v1",
        "clustertrustbundles",
    ));
    let fake = &cluster.server.api.fake;
    let mut bundle: Value = fake
        .get(&bundles.object(name))
        .await
        .unwrap()
        .decode()
        .unwrap();
    bundle["spec"]["trustBundle"] = both.clone().into();
    fake.update(
        &bundles.object(name),
        Bytes::from(bundle.to_string()),
        &WriteOptions::default(),
    )
    .await
    .unwrap();
    // A member hears of it while it runs, and keeps it for its next start.
    let back = cluster.join(None, None).run().await.unwrap();
    let rotation = tokio::spawn(back.rotation.run());
    tokio::time::timeout(Duration::from_secs(30), async {
        while std::fs::read_to_string(state.join("ca.crt")).unwrap() != both {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    rotation.abort();

    // A pin of an authority the member no longer holds does not shut it out: what it
    // was told as a member stands.
    std::fs::write(state.join("ca.crt"), pki.server_ca().trust_pem()).unwrap();
    let stale = CaPin::of(next.server_ca().certificate()).unwrap();
    cluster.join(None, Some(stale)).run().await.unwrap();
}

#[tokio::test]
async fn a_member_renews_at_once_when_its_authority_is_being_replaced() {
    let cluster = Cluster::start(Decision::Sign).await;
    cluster
        .join(Some(TOKEN), Some(cluster.pin()))
        .run()
        .await
        .unwrap();
    let state = cluster.state();
    let first = std::fs::read(state.join("client.pem")).unwrap();

    // Nothing is due while the authority that signed the certificate still signs.
    let unchanged = cluster.join(None, None).run().await.unwrap();
    let rotation = tokio::spawn(unchanged.rotation.run());
    tokio::time::sleep(Duration::from_millis(500)).await;
    rotation.abort();
    let client_requests =
        pending_or_signed(&cluster, "kubernetes.io/kube-apiserver-client-kubelet").await;
    assert_eq!(client_requests, 1);
    assert_eq!(std::fs::read(state.join("client.pem")).unwrap(), first);

    // Another authority leads the published ones: it signs from now on.
    let next = common::pki(&TempDir::new());
    let pki = &cluster.server.pki;
    let both = next.client_ca().trust_pem() + &pki.client_ca().trust_pem();
    let name = "vibernetes.io:kube-apiserver-client:authorities";
    let bundles = ResourceScope::all(GroupVersionResource::from_static(
        "certificates.k8s.io",
        "v1",
        "clustertrustbundles",
    ));
    let fake = &cluster.server.api.fake;
    let mut bundle: Value = fake
        .get(&bundles.object(name))
        .await
        .unwrap()
        .decode()
        .unwrap();
    bundle["spec"]["trustBundle"] = both.into();
    fake.update(
        &bundles.object(name),
        Bytes::from(bundle.to_string()),
        &WriteOptions::default(),
    )
    .await
    .unwrap();
    let back = cluster.join(None, None).run().await.unwrap();
    let rotation = tokio::spawn(back.rotation.run());
    tokio::time::timeout(Duration::from_secs(30), async {
        while std::fs::read(state.join("client.pem")).unwrap() == first {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    rotation.abort();
}

/// How many requests for a signer the cluster holds.
async fn pending_or_signed(cluster: &Cluster, signer: &str) -> usize {
    let all = cluster
        .server
        .api
        .fake
        .list(&requests(), &ListOptions::default())
        .await
        .unwrap();
    all.items
        .iter()
        .map(|item| item.decode::<Value>().unwrap())
        .filter(|csr| csr["spec"]["signerName"] == signer)
        .count()
}

#[tokio::test]
async fn nothing_is_sent_to_a_server_that_is_not_authenticated() {
    let cluster = Cluster::start(Decision::Sign).await;

    let no_trust = cluster.join(Some(TOKEN), None).run().await;
    assert!(matches!(no_trust, Err(JoinError::NoTrust)));

    let other = common::pki(&TempDir::new());
    let wrong_pin = CaPin::of(other.server_ca().certificate()).unwrap();
    let error = cluster
        .join(Some(TOKEN), Some(wrong_pin))
        .run()
        .await
        .err()
        .unwrap();
    assert!(matches!(error, JoinError::Pin { .. }), "{error}");
    assert!(!error.to_string().contains("0123456789abcdef"));

    // A server that does not answer may be of the cluster that is looked for.
    let wrong_pin = CaPin::of(other.server_ca().certificate()).unwrap();
    for silent_first in [true, false] {
        let mut join = cluster.join(Some(TOKEN), Some(wrong_pin.clone()));
        let silent = Server::parse("https://127.0.0.1:1", None).unwrap();
        let at = if silent_first { 0 } else { join.servers.len() };
        join.servers.insert(at, silent);
        let error = join.run().await.err().unwrap();
        assert!(matches!(error, JoinError::Unreachable { .. }), "{error}");
    }

    // An authority file that is not the server's: the handshake fails before any request.
    let mut join = cluster.join(Some(TOKEN), None);
    let ca_file = cluster.dir.0.join("other-ca.crt");
    std::fs::write(&ca_file, other.server_ca().trust_pem()).unwrap();
    join.ca_file = Some(ca_file);
    let join = tokio::time::timeout(Duration::from_secs(20), join.run()).await;
    assert!(matches!(join, Ok(Err(JoinError::Api(_)))));

    assert!(cluster.seen().is_empty());
    assert!(!cluster.state().join("client.pem").exists());

    let no_token = cluster.join(None, Some(cluster.pin())).run().await;
    assert!(matches!(no_token, Err(JoinError::NoCredentials(_))));
    assert!(cluster.seen().is_empty());
}

#[tokio::test]
async fn the_authority_can_come_from_a_file() {
    let cluster = Cluster::start(Decision::Sign).await;
    let ca_file = cluster.dir.0.join("ca.crt");
    std::fs::write(&ca_file, cluster.server.pki.server_ca().trust_pem()).unwrap();
    let mut join = cluster.join(Some(TOKEN), None);
    join.ca_file = Some(ca_file.clone());
    let joined = join.run().await.unwrap();
    assert_eq!(joined.authority_file, ca_file);
    assert!(cluster.state().join("client.pem").exists());
}

#[tokio::test]
async fn a_join_interrupted_while_waiting_resumes_with_the_same_request() {
    let cluster = Cluster::start(Decision::Wait).await;
    let fake = cluster.server.api.fake.clone();
    let waiting = tokio::spawn(cluster.join(Some(TOKEN), Some(cluster.pin())).run());
    while pending(&fake).await.is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    waiting.abort();
    let _ = waiting.await;
    let state = cluster.state();
    assert_eq!(mode(&state.join("client.key.pending")), 0o600);
    assert!(!state.join("client.pem").exists());

    *cluster.decision.lock().unwrap() = Decision::Sign;
    cluster
        .join(Some(TOKEN), Some(cluster.pin()))
        .run()
        .await
        .unwrap();
    let all = fake
        .list(&requests(), &ListOptions::default())
        .await
        .unwrap();
    // The one for the node, resumed, and the one for its network identity.
    assert_eq!(all.items.len(), 2);
    assert!(!state.join("client.key.pending").exists());
}

async fn waits_for_an_answer(cluster: &Cluster) {
    let watching = || {
        let seen = cluster.server.api.seen();
        seen.iter()
            .any(|seen| seen.target.starts_with(CSRS) && seen.target.contains("watch=true"))
    };
    while !watching() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // The server has seen the watch and now opens it.
    tokio::time::sleep(Duration::from_millis(300)).await;
}

#[tokio::test]
async fn a_wait_for_a_certificate_outlasts_a_server_that_restarts() {
    let cluster = Cluster::start(Decision::Wait).await;
    let waiting = tokio::spawn(cluster.join(Some(TOKEN), Some(cluster.pin())).run());
    waits_for_an_answer(&cluster).await;
    let api = &cluster.server.api;
    for _ in 0..2 {
        api.fault(Fault::status(500, &[]));
    }
    api.fake.close_watches();
    while !api.faults.lock().unwrap().is_empty() {
        assert!(!waiting.is_finished(), "gave up on a request that is there");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    *cluster.decision.lock().unwrap() = Decision::Sign;
    let joined = tokio::time::timeout(Duration::from_secs(30), waiting).await;
    joined.unwrap().unwrap().unwrap();
    assert_eq!(keys_asked_for(&cluster, NODE_SIGNER).await.len(), 1);
}

#[tokio::test]
async fn a_wait_for_a_certificate_ends_when_the_token_or_the_request_is_gone() {
    for code in [401, 403, 404] {
        let cluster = Cluster::start(Decision::Wait).await;
        let waiting = tokio::spawn(cluster.join(Some(TOKEN), Some(cluster.pin())).run());
        waits_for_an_answer(&cluster).await;
        let api = &cluster.server.api;
        api.fault(Fault::status(code, &[]));
        api.fake.close_watches();
        let ended = tokio::time::timeout(Duration::from_secs(30), waiting).await;
        let error = ended.unwrap().unwrap().err().unwrap();
        assert!(
            matches!(&error, JoinError::Api(status) if status.code == code),
            "{error}"
        );
    }
}

#[tokio::test]
async fn a_node_that_waits_to_be_let_in_again_takes_up_a_new_token() {
    let cluster = Cluster::start(Decision::Sign).await;
    let file = cluster.dir.0.join("token");
    v8s_apiserver::pki::write_private(&file, TOKEN.as_bytes()).unwrap();
    let mut join = cluster.join(Some(TOKEN), Some(cluster.pin()));
    join.token_file = Some(file.clone());
    let joined = join.run().await.unwrap();

    *cluster.decision.lock().unwrap() = Decision::Wait;
    let api = &cluster.server.api;
    api.turned_away
        .lock()
        .unwrap()
        .push("system:node:n1".to_owned());
    let client = joined.client.clone();
    let rotation = tokio::spawn(joined.rotation.run());
    let refused = client.list(&requests(), &ListOptions::default()).await;
    assert_eq!(refused.unwrap_err().code, 401);
    let asked_with = async |token: &str| {
        let bearer = format!("Bearer {token}");
        let asked = || {
            let seen = api.seen();
            seen.iter().any(|seen| {
                seen.method == Method::POST
                    && seen.header("authorization") == bearer
                    && String::from_utf8_lossy(&seen.body).contains(NODE_SIGNER)
            })
        };
        tokio::time::timeout(Duration::from_secs(60), async {
            while !asked() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
    };
    while pending(&api.fake).await.is_empty() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let new = "fedcba.fedcba9876543210";
    v8s_apiserver::pki::write_private(&file, new.as_bytes()).unwrap();
    asked_with(new).await.unwrap();
    // Over the key that has the name.
    let asked = keys_asked_for(&cluster, NODE_SIGNER).await;
    assert_eq!(asked.len(), 3);
    assert!(asked.iter().all(|(_, key)| *key == asked[0].1));
    rotation.abort();
}

#[tokio::test]
async fn a_refused_or_wrong_certificate_is_not_used() {
    let cluster = Cluster::start(Decision::Deny).await;
    let join = || cluster.join(Some(TOKEN), Some(cluster.pin())).run();
    let denied = join().await.err().unwrap();
    assert!(
        matches!(&denied, JoinError::Refused { state, message, .. }
            if state == "denied" && message == "not this one"),
        "{denied}"
    );
    let state = cluster.state();
    assert!(!state.join("client.key.pending").exists());

    *cluster.decision.lock().unwrap() = Decision::SignAnother;
    let wrong = join().await.err().unwrap();
    assert!(matches!(wrong, JoinError::Issued(_)), "{wrong}");
    assert!(!state.join("client.pem").exists());

    // Each attempt was a request of its own, with a key of its own; the last one was
    // followed by the request for the network identity.
    *cluster.decision.lock().unwrap() = Decision::Sign;
    join().await.unwrap();
    let all = cluster
        .server
        .api
        .fake
        .list(&requests(), &ListOptions::default())
        .await
        .unwrap();
    assert_eq!(all.items.len(), 4);
}

/// The keys the requests for a signer are for, oldest request first, by their names.
async fn keys_asked_for(cluster: &Cluster, signer: &str) -> Vec<(String, [u8; 48])> {
    let fake = &cluster.server.api.fake;
    let all = fake.list(&requests(), &ListOptions::default()).await;
    let mut requests: Vec<Value> = all
        .unwrap()
        .items
        .iter()
        .map(|item| item.decode().unwrap())
        .filter(|csr: &Value| csr["spec"]["signerName"] == signer)
        .collect();
    requests.sort_by_key(|csr| {
        let revision = csr["metadata"]["resourceVersion"].as_str().unwrap();
        revision.parse::<u64>().unwrap()
    });
    requests
        .iter()
        .map(|csr| {
            let request = STANDARD.decode(csr["spec"]["request"].as_str().unwrap());
            let request = v8s_apiserver::pki::inspect_request(&request.unwrap()).unwrap();
            let name = csr["metadata"]["name"].as_str().unwrap();
            (name.to_owned(), request.pin())
        })
        .collect()
}

const NODE_SIGNER: &str = "kubernetes.io/kube-apiserver-client-kubelet";

#[tokio::test]
async fn a_node_the_cluster_does_not_know_any_more_joins_again_with_its_key() {
    let cluster = Cluster::start(Decision::Sign).await;
    let join = cluster.join(Some(TOKEN), Some(cluster.pin()));
    let joined = join.run().await.unwrap();
    let file = cluster.state().join("client.pem");
    let first = std::fs::read(&file).unwrap();

    *cluster.decision.lock().unwrap() = Decision::Wait;
    let turned_away = &cluster.server.api.turned_away;
    turned_away
        .lock()
        .unwrap()
        .push("system:node:n1".to_owned());
    let client = joined.client.clone();
    let mut certificates = joined.rotation.client_certificates();
    let rotation = tokio::spawn(joined.rotation.run());
    let refused = client.list(&requests(), &ListOptions::default()).await;
    assert_eq!(refused.unwrap_err().code, 401);
    tokio::time::timeout(Duration::from_secs(30), async {
        while keys_asked_for(&cluster, NODE_SIGNER).await.len() < 2 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    // Before the new certificate is there: it has the name that is turned away.
    turned_away.lock().unwrap().clear();
    *cluster.decision.lock().unwrap() = Decision::Sign;
    tokio::time::timeout(Duration::from_secs(5), certificates.changed())
        .await
        .unwrap()
        .unwrap();
    assert_ne!(std::fs::read(&file).unwrap(), first);

    let asked = keys_asked_for(&cluster, NODE_SIGNER).await;
    assert_eq!(asked.len(), 2);
    assert_ne!(asked[0].0, asked[1].0);
    assert_eq!(asked[0].1, asked[1].1);
    rotation.abort();
}

#[tokio::test]
async fn the_key_a_node_serves_with_is_made_known_at_every_start() {
    let cluster = Cluster::start(Decision::Sign).await;
    let signer = "kubernetes.io/kubelet-serving";
    for start in 1..=2 {
        let token = (start == 1).then_some(TOKEN);
        let joined = cluster.join(token, Some(cluster.pin())).run().await;
        let rotation = joined.unwrap().rotation;
        let mut serving = rotation.serving();
        let running = tokio::spawn(rotation.run());
        let certified = async {
            while pending_or_signed(&cluster, signer).await < start {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            serving.wait_for(Option::is_some).await.unwrap();
            while !cluster.state().join("serving.pem").exists() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let known = tokio::time::timeout(Duration::from_secs(30), certified).await;
        known.expect("the key was not asked for");
        running.abort();
    }
    let asked = keys_asked_for(&cluster, signer).await;
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[0].1, asked[1].1);
}

#[tokio::test]
async fn a_join_the_cluster_did_not_complete_goes_on_with_the_same_key() {
    // Expired when it is issued.
    let cluster = Cluster::start(Decision::SignBackdated(Duration::from_secs(700))).await;
    let join = || cluster.join(Some(TOKEN), Some(cluster.pin())).run();
    let failed = join().await.err().unwrap();
    assert!(matches!(failed, JoinError::Issued(_)), "{failed}");
    let state = cluster.state();
    assert!(!state.join("client.pem").exists());
    assert_eq!(mode(&state.join("client.key.held")), 0o600);

    *cluster.decision.lock().unwrap() = Decision::Sign;
    join().await.unwrap();
    assert!(!state.join("client.key.held").exists());
    let asked = keys_asked_for(&cluster, NODE_SIGNER).await;
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[0].1, asked[1].1);
}

fn slice_of(index: usize, server: &TestServer) -> Bytes {
    json!({
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSlice",
        "metadata": {
            "name": format!("kubernetes-{index}"),
            "namespace": "default",
            "labels": {"kubernetes.io/service-name": "kubernetes"},
        },
        "addressType": "IPv4",
        "endpoints": [{"addresses": ["127.0.0.1"], "conditions": {"ready": true}}],
        "ports": [{"name": "https", "port": server.addr.port()}],
    })
    .to_string()
    .into()
}

async fn renew_lease(client: &dyn Client, round: u32) {
    let leases = ResourceScope::namespaced(
        GroupVersionResource::from_static("coordination.k8s.io", "v1", "leases"),
        "kube-node-lease",
    );
    let lease = json!({
        "apiVersion": "coordination.k8s.io/v1",
        "kind": "Lease",
        "metadata": {"name": "n1", "namespace": "kube-node-lease"},
        "spec": {"holderIdentity": "n1", "leaseTransitions": round},
    });
    let body = Bytes::from(lease.to_string());
    let options = WriteOptions::default();
    let written = if round == 0 {
        client.create(&leases, body, &options).await
    } else {
        client.update(&leases.object("n1"), body, &options).await
    };
    written.unwrap();
}

#[tokio::test]
async fn a_node_goes_on_with_the_other_servers_when_the_one_it_joined_goes_away() {
    let mut cluster = Cluster::start(Decision::Sign).await;
    let mut second = cluster.server.replica().await;
    let mut third = cluster.server.replica().await;
    let slices = ResourceScope::namespaced(
        GroupVersionResource::from_static("discovery.k8s.io", "v1", "endpointslices"),
        "default",
    );
    for (index, server) in [&cluster.server, &second, &third].into_iter().enumerate() {
        let fake = &cluster.server.api.fake;
        fake.create(&slices, slice_of(index, server), &WriteOptions::default())
            .await
            .unwrap();
    }

    // Joined through the first server alone, the node learns of all three and keeps them.
    let joined = cluster
        .join(Some(TOKEN), Some(cluster.pin()))
        .run()
        .await
        .unwrap();
    let (client, network_client) = (joined.client.clone(), joined.network_client.clone());
    let rotation = tokio::spawn(joined.rotation.run());
    let stored = cluster.state().join("servers");
    tokio::time::timeout(Duration::from_secs(20), async {
        while std::fs::read_to_string(&stored)
            .unwrap_or_default()
            .lines()
            .count()
            < 3
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(mode(&stored), 0o600);
    renew_lease(&client, 0).await;

    // What keeps a Node ready is its lease: it is renewed through whichever server is
    // left, by both identities' connections, and a read never fails for the loss.
    let read = |client: v8s_client::HttpClient| async move {
        client
            .list(&requests(), &ListOptions::default())
            .await
            .unwrap();
    };
    cluster.server.stop().await;
    read(client.clone()).await;
    read(network_client.clone()).await;
    renew_lease(&client, 1).await;
    second.stop().await;
    read(client.clone()).await;
    read(network_client.clone()).await;
    renew_lease(&client, 2).await;
    rotation.abort();

    // A restart names the server that is gone, and comes back through the stored ones.
    let again = cluster.join(None, None).run().await.unwrap();
    read(again.client.clone()).await;
    read(again.network_client.clone()).await;
    renew_lease(&again.client, 3).await;

    // A server that returns is found again when the last one goes.
    third.stop().await;
    second.listen().await;
    read(again.client.clone()).await;
}

#[tokio::test]
async fn certificates_are_renewed_before_they_expire() {
    // Signed 508 s ago for 600 s: 70 to 90 percent of its life end within two seconds.
    let cluster = Cluster::start(Decision::SignBackdated(Duration::from_secs(508))).await;
    let joined = cluster
        .join(Some(TOKEN), Some(cluster.pin()))
        .run()
        .await
        .unwrap();
    *cluster.decision.lock().unwrap() = Decision::Sign;
    let state = cluster.state();
    let first = std::fs::read(state.join("client.pem")).unwrap();
    let before = cluster.seen().len();

    let mut serving = joined.rotation.serving();
    assert!(serving.borrow().is_none());
    let rotation = tokio::spawn(joined.rotation.run());
    tokio::time::timeout(Duration::from_secs(30), async {
        serving.changed().await.unwrap();
        while std::fs::read(state.join("client.pem")).unwrap() == first {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    rotation.abort();

    assert!(serving.borrow().is_some());
    assert_eq!(mode(&state.join("serving.pem")), 0o600);
    // Both were asked for as the node, with its certificate.
    let renewals: Vec<_> = cluster.seen().split_off(before);
    let posts: Vec<_> = renewals
        .iter()
        .filter(|seen| seen.2 == Method::POST)
        .collect();
    // The network identity may have come due as well.
    assert!((2..=3).contains(&posts.len()), "{}", posts.len());
    // Certificates are asked for as the node. The servers of the cluster are followed
    // as the network identity, and nothing else is. None carries the token.
    assert!(renewals.iter().all(|(peer, token, _, target)| {
        let expected = if target.contains("/endpointslices") {
            "system:node-network:n1"
        } else {
            "system:node:n1"
        };
        peer.as_deref() == Some(expected) && !token
    }));

    let all = cluster
        .server
        .api
        .fake
        .list(&requests(), &ListOptions::default())
        .await
        .unwrap();
    let serving_request = all
        .items
        .iter()
        .map(|item| item.decode::<Value>().unwrap())
        .find(|csr| csr["spec"]["signerName"] == "kubernetes.io/kubelet-serving")
        .unwrap();
    assert_eq!(
        serving_request["spec"]["usages"],
        json!(["digital signature", "server auth"])
    );
    let request = STANDARD
        .decode(serving_request["spec"]["request"].as_str().unwrap())
        .unwrap();
    let request = v8s_apiserver::pki::inspect_request(&request).unwrap();
    assert_eq!(request.dns_names, ["n1"]);
    assert_eq!(
        request.ip_addresses,
        ["192.0.2.1".parse::<std::net::IpAddr>().unwrap()]
    );

    // The renewed certificate is what the next start uses.
    joined
        .client
        .list(&requests(), &ListOptions::default())
        .await
        .unwrap();
    cluster.join(None, None).run().await.unwrap();
}
