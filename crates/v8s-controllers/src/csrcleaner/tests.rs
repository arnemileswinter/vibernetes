use serde_json::{Value, json};

use super::*;
use crate::certificates::testing::{CLIENT_USAGES, FakePki, csr, node_request};
use crate::framework::testing::{Harness, START};

fn at(offset_minutes: i64) -> Timestamp {
    Timestamp::from_second(START + offset_minutes * 60).unwrap()
}

/// A request created `age` minutes ago with conditions updated at the given minute offsets
/// and, optionally, a certificate expiring at an offset.
fn request(
    name: &str,
    age: i64,
    conditions: &[(&str, i64)],
    certificate_expires: Option<i64>,
) -> Value {
    let mut request = csr(
        name,
        crate::certificates::KUBE_APISERVER_CLIENT_KUBELET,
        "u",
        &[],
        &node_request("n1"),
        CLIENT_USAGES,
    );
    request["metadata"]["creationTimestamp"] = json!(at(-age).to_string());
    let conditions: Vec<Value> = conditions
        .iter()
        .map(|(kind, minutes)| {
            json!({"type": kind, "status": "True", "lastUpdateTime": at(*minutes).to_string()})
        })
        .collect();
    request["status"] = json!({"conditions": conditions});
    if let Some(expires) = certificate_expires {
        let certificate = json!({"expires": at(expires).to_string()}).to_string();
        request["status"]["certificate"] = json!(k8s_openapi::ByteString(certificate.into_bytes()));
    }
    request
}

const DAY: i64 = 24 * 60;

fn cases() -> Vec<(Value, bool)> {
    vec![
        (
            request("issued-recently", 59, &[("Approved", -59)], Some(600)),
            false,
        ),
        (
            request("issued-long-ago", 61, &[("Approved", -61)], Some(600)),
            true,
        ),
        (
            request("approved-not-issued", 300, &[("Approved", -300)], None),
            false,
        ),
        (
            request("denied-recently", 59, &[("Denied", -59)], None),
            false,
        ),
        (
            request("denied-long-ago", 61, &[("Denied", -61)], None),
            true,
        ),
        (
            request(
                "failed-recently",
                59,
                &[("Approved", -59), ("Failed", -59)],
                None,
            ),
            false,
        ),
        (
            request(
                "failed-long-ago",
                90,
                &[("Approved", -90), ("Failed", -61)],
                None,
            ),
            true,
        ),
        (
            request("certificate-valid", 5, &[("Approved", -5)], Some(1)),
            false,
        ),
        (
            request("certificate-expired", 5, &[("Approved", -5)], Some(-1)),
            true,
        ),
        (
            request(
                "denied-with-expired-certificate",
                5,
                &[("Denied", -5)],
                Some(-1),
            ),
            false,
        ),
        (request("pending-recently", DAY - 1, &[], None), false),
        (request("pending-too-long", DAY + 1, &[], None), true),
        (
            request(
                "unknown-condition-old",
                3 * DAY,
                &[("Other", -3 * DAY)],
                None,
            ),
            false,
        ),
    ]
}

#[test]
fn expiry_table() {
    for (request, delete) in cases() {
        let name = request["metadata"]["name"].as_str().unwrap().to_owned();
        let csr: CertificateSigningRequest = serde_json::from_value(request).unwrap();
        assert_eq!(expired(&csr, &FakePki, at(0)).is_some(), delete, "{name}");
    }
    // A certificate that cannot be read does not expire a request.
    let mut unreadable = request("x", 5, &[("Approved", -5)], None);
    unreadable["status"]["certificate"] = json!("bm9wZQ==");
    let csr: CertificateSigningRequest = serde_json::from_value(unreadable).unwrap();
    assert_eq!(expired(&csr, &FakePki, at(0)), None);
}

#[tokio::test(start_paused = true)]
async fn sweeps_delete_what_expired_and_come_back_every_hour() {
    let mut h = Harness::new();
    let cleaner = CsrCleanerController::new(&h.ctx, Arc::new(FakePki));
    for (request, _) in cases() {
        // The fake API stamps creation itself; only conditions and certificates count here.
        if !request["metadata"]["name"]
            .as_str()
            .unwrap()
            .starts_with("pending")
        {
            h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &request).await;
        }
    }
    h.spawn(move |shutdown| async move { cleaner.run(shutdown).await });
    h.settle().await;
    for (request, delete) in cases() {
        let name = request["metadata"]["name"].as_str().unwrap();
        if !name.starts_with("pending") {
            let gone = h
                .try_get(&CERTIFICATE_SIGNING_REQUESTS, "", name)
                .await
                .is_none();
            assert_eq!(gone, delete, "{name}");
        }
    }
    // Two minutes later a certificate has expired, which the next sweep notices.
    assert!(
        h.try_get(&CERTIFICATE_SIGNING_REQUESTS, "", "certificate-valid")
            .await
            .is_some()
    );
    h.advance(Duration::from_secs(3600)).await;
    assert!(
        h.try_get(&CERTIFICATE_SIGNING_REQUESTS, "", "certificate-valid")
            .await
            .is_none()
    );
    assert!(
        h.try_get(&CERTIFICATE_SIGNING_REQUESTS, "", "approved-not-issued")
            .await
            .is_some()
    );
    h.stop().await;
}

/// Panics at a certificate that says `broken`.
struct Breaking;

impl Pki for Breaking {
    fn inspect(&self, request: &[u8]) -> Result<crate::certificates::Request, String> {
        FakePki.inspect(request)
    }

    fn sign(
        &self,
        signer_name: &str,
        request: &[u8],
        usages: &[String],
        ttl: Duration,
        now: Timestamp,
    ) -> Result<Vec<u8>, String> {
        FakePki.sign(signer_name, request, usages, ttl, now)
    }

    fn expiry(&self, certificate: &[u8]) -> Option<Timestamp> {
        assert_ne!(certificate, b"broken", "it breaks its reader");
        FakePki.expiry(certificate)
    }
}

#[tokio::test(start_paused = true)]
async fn a_certificate_that_panics_its_reader_keeps_no_other_request_from_its_end() {
    let mut h = Harness::new();
    let cleaner = CsrCleanerController::new(&h.ctx, Arc::new(Breaking));
    let mut broken = request("a-broken", 5, &[("Approved", -5)], None);
    let certificate = k8s_openapi::ByteString(b"broken".to_vec());
    broken["status"]["certificate"] = json!(certificate);
    let old = request("b", 5, &[("Approved", -5)], Some(-1));
    for request in [broken, old] {
        h.create(&CERTIFICATE_SIGNING_REQUESTS, "", &request).await;
    }
    h.spawn(move |shutdown| async move { cleaner.run(shutdown).await });
    h.settle().await;
    let left = h.list(&CERTIFICATE_SIGNING_REQUESTS, "").await;
    let names: Vec<&str> = left.iter().map(|request| &*request.meta.name).collect();
    assert_eq!(names, ["a-broken"]);
    h.stop().await;
}
