use k8s_openapi::jiff::Timestamp;
use serde_json::Value;
use v8s_api::client::fake::FakeClient;
use v8s_api::client::{DeleteOptions, ListOptions};
use v8s_api::time::Time;

use super::*;
use crate::api::PODS;

const START: i64 = 1_700_000_000;
const SIGNER: &str = "example.com/signer";

struct Node {
    client: Arc<FakeClient>,
    clock: Clock,
    certificates: PodCertificates,
    pod: Pod,
}

async fn create(client: &FakeClient, scope: &ResourceScope, body: Value) -> Object {
    client
        .create(
            scope,
            Bytes::from(body.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap()
}

use v8s_api::client::Object;

fn projection(value: Value) -> PodCertificateProjection {
    serde_json::from_value(value).unwrap()
}

fn source() -> PodCertificateProjection {
    projection(json!({"signerName": SIGNER, "keyType": "ED25519", "credentialBundlePath": "c.pem"}))
}

fn rfc3339(unix_seconds: i64) -> String {
    Timestamp::from_second(unix_seconds).unwrap().to_string()
}

impl Node {
    async fn new() -> Self {
        let clock = Clock::starting_at(START);
        let client = Arc::new(FakeClient::new());
        client.set_now(Time::from_unix(START));
        create(
            &client,
            &ResourceScope::all(NODES),
            json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n1"}}),
        )
        .await;
        create(
            &client,
            &ResourceScope::namespaced(SERVICE_ACCOUNTS, "ns"),
            json!({"apiVersion": "v1", "kind": "ServiceAccount",
                "metadata": {"name": "builder", "namespace": "ns"}}),
        )
        .await;
        let pod = create(
            &client,
            &ResourceScope::namespaced(PODS, "ns"),
            json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p", "namespace": "ns"},
                "spec": {"nodeName": "n1", "serviceAccountName": "builder",
                    "containers": [{"name": "a", "image": "busybox"}]}}),
        )
        .await
        .decode()
        .unwrap();
        Self {
            certificates: PodCertificates::new(client.clone(), clock).without_jitter(),
            client,
            clock,
            pod,
        }
    }

    async fn uid(&self, target: &ResourceRef) -> String {
        self.client.get(target).await.unwrap().meta.uid.to_string()
    }

    async fn requests(&self) -> Vec<Value> {
        let scope = ResourceScope::namespaced(POD_CERTIFICATE_REQUESTS, "ns");
        let list = self
            .client
            .list(&scope, &ListOptions::default())
            .await
            .unwrap();
        list.items.iter().map(|o| o.decode().unwrap()).collect()
    }

    /// Answers every request that has no status yet.
    async fn answer(&self, status: &Value) -> usize {
        let mut answered = 0;
        for mut request in self.requests().await {
            if request.get("status").is_some() {
                continue;
            }
            let name = request["metadata"]["name"].as_str().unwrap().to_owned();
            request["status"] = status.clone();
            let target = ResourceScope::namespaced(POD_CERTIFICATE_REQUESTS, "ns").object(name);
            self.client
                .update(
                    &target,
                    Bytes::from(request.to_string()),
                    &WriteOptions::default(),
                )
                .await
                .unwrap();
            answered += 1;
        }
        answered
    }

    fn issued(&self, certificate: &[u8], refresh_after: i64) -> Value {
        let mut chain = b"issuer: someone\n".to_vec();
        pem::encode("CERTIFICATE", certificate, &mut chain);
        let now = self.clock.unix_seconds();
        json!({
            "conditions": [{"type": "Issued", "status": "True", "reason": "Signed", "message": "",
                "lastTransitionTime": rfc3339(now)}],
            "certificateChain": String::from_utf8(chain).unwrap(),
            "notBefore": rfc3339(now),
            "beginRefreshAt": rfc3339(now + refresh_after),
            "notAfter": rfc3339(now + 2 * refresh_after),
        })
    }

    async fn credentials(
        &self,
        source: &PodCertificateProjection,
    ) -> Result<Credentials, PodCertificateError> {
        self.certificates
            .credentials(&self.pod, "creds", 0, source)
            .await
    }
}

fn chain_of(certificate: &[u8]) -> Vec<u8> {
    let mut chain = Vec::new();
    pem::encode("CERTIFICATE", certificate, &mut chain);
    chain
}

#[tokio::test(start_paused = true)]
async fn requests_a_certificate_and_waits_for_the_signer() {
    let node = Node::new().await;
    let source = projection(json!({"signerName": SIGNER, "keyType": "ECDSAP256",
        "maxExpirationSeconds": 7200, "keyPath": "key.pem",
        "userAnnotations": {"example.com/tier": "gold"}}));

    let error = node.credentials(&source).await.unwrap_err();
    assert!(
        matches!(error, PodCertificateError::NotIssuedYet),
        "{error}"
    );
    assert!(
        node.clock.unix_seconds() - START >= 4,
        "the first call waits for the signer"
    );
    let error = node.credentials(&source).await.unwrap_err();
    assert!(
        matches!(error, PodCertificateError::NotIssuedYet),
        "{error}"
    );

    let requests = node.requests().await;
    assert_eq!(requests.len(), 1, "waiting does not ask again");
    let request = &requests[0];
    let pod_uid = node.pod.metadata.uid.clone().unwrap();
    assert!(
        request["metadata"]["name"]
            .as_str()
            .unwrap()
            .starts_with("req-")
    );
    assert_eq!(
        request["metadata"]["ownerReferences"],
        json!([{"apiVersion": "v1", "kind": "Pod", "name": "p", "uid": pod_uid}])
    );
    let spec = &request["spec"];
    let stub = STANDARD
        .decode(spec["stubPKCS10Request"].as_str().unwrap())
        .unwrap();
    assert_eq!(stub[0], 0x30);
    let mut want = json!({
        "signerName": SIGNER,
        "podName": "p",
        "podUID": pod_uid,
        "serviceAccountName": "builder",
        "serviceAccountUID": node.uid(&ResourceScope::namespaced(SERVICE_ACCOUNTS, "ns").object("builder")).await,
        "nodeName": "n1",
        "nodeUID": node.uid(&ResourceRef::cluster(NODES, "n1")).await,
        "maxExpirationSeconds": 7200,
        "unverifiedUserAnnotations": {"example.com/tier": "gold"},
    });
    want["stubPKCS10Request"] = spec["stubPKCS10Request"].clone();
    assert_eq!(spec, &want);

    assert_eq!(node.answer(&node.issued(b"leaf", 3600)).await, 1);
    let credentials = node.credentials(&source).await.unwrap();
    assert_eq!(
        credentials.chain,
        chain_of(b"leaf"),
        "only the certificates remain of the chain"
    );
    let key = String::from_utf8(credentials.key.clone()).unwrap();
    assert!(key.starts_with("-----BEGIN PRIVATE KEY-----\n"), "{key}");
    assert_eq!(pem::blocks(&key).len(), 1);
    assert_eq!(credentials.refresh_in, 3600);

    tokio::time::sleep(Duration::from_secs(600)).await;
    let again = node.credentials(&source).await.unwrap();
    assert_eq!(
        (again.key, again.chain, again.refresh_in),
        (credentials.key, credentials.chain, 3000)
    );
    assert_eq!(node.requests().await.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn an_answer_during_the_wait_is_picked_up() {
    let node = Arc::new(Node::new().await);
    let signer = {
        let node = node.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(700)).await;
                if node.answer(&node.issued(b"leaf", 3600)).await > 0 {
                    return;
                }
            }
        })
    };
    let credentials = node.credentials(&source()).await.unwrap();
    assert_eq!(credentials.chain, chain_of(b"leaf"));
    assert!(node.clock.unix_seconds() - START < 3);
    signer.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn denial_and_failure_are_final() {
    for kind in ["Denied", "Failed"] {
        let node = Node::new().await;
        node.credentials(&source()).await.unwrap_err();
        let status = json!({"conditions": [{"type": kind, "status": "True", "reason": "NoSuchSigner",
            "message": "nobody signs this", "lastTransitionTime": rfc3339(START)}]});
        assert_eq!(node.answer(&status).await, 1);
        for _ in 0..2 {
            let error = node.credentials(&source()).await.unwrap_err();
            assert_eq!(
                error.to_string(),
                format!(
                    "PodCertificateRequest was permanently {}: reason=\"NoSuchSigner\" message=\"nobody signs this\"",
                    kind.to_lowercase()
                )
            );
        }
        assert_eq!(node.requests().await.len(), 1, "{kind}");
    }
}

#[tokio::test(start_paused = true)]
async fn refreshes_with_a_new_key_when_the_signer_says_so() {
    let node = Node::new().await;
    node.credentials(&source()).await.unwrap_err();
    node.answer(&node.issued(b"first", 3600)).await;
    let first = node.credentials(&source()).await.unwrap();

    tokio::time::sleep(Duration::from_secs(3600)).await;
    let during = node.credentials(&source()).await.unwrap();
    assert_eq!((&during.key, &during.chain), (&first.key, &first.chain));
    assert_eq!(during.refresh_in, REFRESH_POLL_SECONDS);
    assert_eq!(
        node.requests().await.len(),
        2,
        "a second request asks for the next certificate"
    );
    let during = node.credentials(&source()).await.unwrap();
    assert_eq!(
        during.chain, first.chain,
        "the old certificate serves until the new one is there"
    );
    assert_eq!(node.requests().await.len(), 2);

    assert_eq!(node.answer(&node.issued(b"second", 3600)).await, 1);
    let second = node.credentials(&source()).await.unwrap();
    assert_eq!(second.chain, chain_of(b"second"));
    assert_ne!(second.key, first.key);
    assert_eq!(second.refresh_in, 3600);
}

#[tokio::test(start_paused = true)]
async fn deleted_requests_are_made_again() {
    let node = Node::new().await;
    node.credentials(&source()).await.unwrap_err();
    let delete_all = || async {
        for request in node.requests().await {
            let name = request["metadata"]["name"].as_str().unwrap().to_owned();
            let target = ResourceScope::namespaced(POD_CERTIFICATE_REQUESTS, "ns").object(name);
            node.client
                .delete(&target, &DeleteOptions::default())
                .await
                .unwrap();
        }
    };
    delete_all().await;
    // For a while the request may just not have arrived where it is read.
    let error = node.credentials(&source()).await.unwrap_err();
    assert!(
        matches!(error, PodCertificateError::NotIssuedYet),
        "{error}"
    );
    tokio::time::sleep(Duration::from_secs(ASSUME_DELETED_SECONDS.unsigned_abs())).await;
    let error = node.credentials(&source()).await.unwrap_err();
    assert!(matches!(error, PodCertificateError::Deleted(_)), "{error}");
    assert!(node.requests().await.is_empty());
    node.client
        .set_now(Time::from_unix(node.clock.unix_seconds()));
    node.credentials(&source()).await.unwrap_err();
    assert_eq!(node.requests().await.len(), 1);

    node.answer(&node.issued(b"first", 3600)).await;
    let first = node.credentials(&source()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3600)).await;
    node.client
        .set_now(Time::from_unix(node.clock.unix_seconds()));
    node.credentials(&source()).await.unwrap();
    delete_all().await;
    tokio::time::sleep(Duration::from_secs(
        ASSUME_DELETED_SECONDS.unsigned_abs() + 1,
    ))
    .await;
    node.client
        .set_now(Time::from_unix(node.clock.unix_seconds()));
    let still = node.credentials(&source()).await.unwrap();
    assert_eq!(still.chain, first.chain);
    assert_eq!(
        node.requests().await.len(),
        1,
        "the lost refresh request was made again"
    );
}

#[tokio::test(start_paused = true)]
async fn a_changed_projection_starts_over_and_a_gone_pod_is_forgotten() {
    let node = Node::new().await;
    node.credentials(&source()).await.unwrap_err();
    node.answer(&node.issued(b"first", 3600)).await;
    node.credentials(&source()).await.unwrap();

    let changed = projection(json!({"signerName": "example.com/other", "keyType": "ED25519"}));
    node.credentials(&changed).await.unwrap_err();
    let requests = node.requests().await;
    assert_eq!(requests.len(), 2);
    assert!(
        requests
            .iter()
            .any(|r| r["spec"]["signerName"] == "example.com/other")
    );

    node.answer(&node.issued(b"other", 3600)).await;
    node.credentials(&changed).await.unwrap();
    node.certificates
        .forget(node.pod.metadata.uid.as_deref().unwrap());
    node.credentials(&changed).await.unwrap_err();
    assert_eq!(node.requests().await.len(), 3);
}

#[tokio::test(start_paused = true)]
async fn requests_that_cannot_be_made_say_why() {
    let node = Node::new().await;
    let unknown = projection(json!({"signerName": SIGNER, "keyType": "DSA1024"}));
    let error = node.credentials(&unknown).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "while generating keypair: unknown key type \"DSA1024\""
    );

    let mut homeless = node.pod.clone();
    homeless.spec.as_mut().unwrap().service_account_name = Some("absent".to_owned());
    let error = node
        .certificates
        .credentials(&homeless, "creds", 0, &source())
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("while fetching service account: "),
        "{error}"
    );
    assert!(node.requests().await.is_empty());
}

#[test]
fn every_key_type_of_the_api_is_known() {
    let names = [
        "ED25519",
        "ECDSAP256",
        "ECDSAP384",
        "ECDSAP521",
        "RSA3072",
        "RSA4096",
        "MLDSA44",
        "MLDSA65",
        "MLDSA87",
    ];
    let known: Vec<RequestKeyType> = names.iter().map(|n| key_type(n).unwrap()).collect();
    assert_eq!(known.len(), RequestKeyType::ALL.len());
    for key_type in RequestKeyType::ALL {
        assert!(known.contains(key_type), "{key_type}");
    }
}

#[test]
fn absent_optional_fields_are_left_out_of_requests() {
    let body = json!({"spec": {"signerName": "s", "maxExpirationSeconds": null,
        "unverifiedUserAnnotations": null, "podName": "p"}, "status": null});
    assert_eq!(
        without_absent(body),
        json!({"spec": {"signerName": "s", "podName": "p"}})
    );
}
