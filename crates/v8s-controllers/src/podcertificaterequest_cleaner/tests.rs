use serde_json::json;

use super::*;
use crate::framework::testing::Harness;

const NS: &str = "ns";

async fn request(h: &Harness, name: &str) {
    let body = json!({
        "apiVersion": "certificates.k8s.io/v1",
        "kind": "PodCertificateRequest",
        "metadata": {"name": name},
        "spec": {"signerName": "example.com/signer", "podName": "p"},
    });
    h.create(&POD_CERTIFICATE_REQUESTS, NS, &body).await;
}

async fn names(h: &Harness) -> Vec<String> {
    let requests = h.list(&POD_CERTIFICATE_REQUESTS, NS).await;
    let mut names: Vec<String> = requests.iter().map(|r| r.meta.name.to_string()).collect();
    names.sort();
    names
}

#[tokio::test(start_paused = true)]
async fn requests_go_a_quarter_of_an_hour_after_they_were_made() {
    let mut h = Harness::new();
    request(&h, "first").await;
    let cleaner = PodCertificateRequestCleaner::new(&h.ctx);
    h.spawn(move |shutdown| async move { cleaner.run(shutdown).await });
    h.advance(Duration::from_secs(8 * 60)).await;
    request(&h, "second").await;
    assert_eq!(names(&h).await, ["first", "second"]);

    h.advance(Duration::from_secs(6 * 60)).await;
    assert_eq!(names(&h).await, ["first", "second"], "not old enough");
    h.advance(Duration::from_secs(6 * 60)).await;
    assert_eq!(names(&h).await, ["second"]);
    h.advance(Duration::from_secs(10 * 60)).await;
    assert!(names(&h).await.is_empty());
    h.stop().await;
}
