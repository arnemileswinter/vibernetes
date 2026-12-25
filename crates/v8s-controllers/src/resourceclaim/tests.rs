use serde_json::{Value, json};
use v8s_api::client::Object;
use v8s_api::status::Status;

use super::*;
use crate::framework::testing::Harness;

const NS: &str = "my-namespace";

fn start() -> Harness {
    let mut h = Harness::new();
    let controller = ResourceClaimController::new(&h.ctx);
    h.start(controller.claims());
    h.start(controller);
    h
}

fn pod(name: &str, claims: Value) -> Value {
    let mut pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name},
        "spec": {"containers": [{"name": "main", "image": "registry.example/app:1"}]},
    });
    pod["spec"]["resourceClaims"] = claims;
    pod
}

fn templated(name: &str) -> Value {
    pod(
        name,
        json!([{"name": "my-pod-claim", "resourceClaimTemplateName": "my-template"}]),
    )
}

fn template() -> Value {
    json!({
        "apiVersion": "resource.k8s.io/v1",
        "kind": "ResourceClaimTemplate",
        "metadata": {"name": "my-template"},
        "spec": {
            "metadata": {"labels": {"from": "template"}, "annotations": {"note": "kept"}},
            "spec": {"devices": {"requests": [
                {"name": "req-0", "exactly": {"deviceClassName": "gpu", "adminAccess": true}},
            ]}},
        },
    })
}

fn claim(name: &str) -> Value {
    json!({
        "apiVersion": "resource.k8s.io/v1",
        "kind": "ResourceClaim",
        "metadata": {"name": name},
        "spec": {"devices": {"requests": [{"name": "req-0", "exactly": {"deviceClassName": "gpu"}}]}},
    })
}

fn owned_by(mut claim: Value, pod: &Object) -> Value {
    claim["metadata"]["ownerReferences"] = json!([{
        "apiVersion": "v1", "kind": "Pod", "name": &*pod.meta.name, "uid": &*pod.meta.uid,
        "controller": true,
    }]);
    claim["metadata"]["annotations"] = json!({POD_CLAIM_NAME_ANNOTATION: "my-pod-claim"});
    claim
}

fn allocated(mut claim: Value) -> Value {
    claim["status"]["allocation"] = json!({"devices": {"results": [
        {"request": "req-0", "driver": "gpu.example", "pool": "node-1", "device": "gpu-0"},
    ]}});
    claim
}

fn structured(mut claim: Value) -> Value {
    claim["metadata"]["finalizers"] = json!([FINALIZER]);
    allocated(claim)
}

fn reference(name: &str, uid: &str) -> Value {
    json!({"resource": "pods", "name": name, "uid": uid})
}

fn reserved(mut claim: Value, consumers: &[Value]) -> Value {
    claim["status"]["reservedFor"] = consumers.into();
    claim
}

async fn claims(h: &Harness) -> Vec<Value> {
    h.list_as(&RESOURCE_CLAIMS, NS).await
}

async fn statuses(h: &Harness, pod: &str) -> Value {
    let pod: Value = h.get(&PODS, NS, pod).await;
    pod["status"]["resourceClaimStatuses"].clone()
}

async fn settle(h: &Harness) {
    for _ in 0..3 {
        h.settle().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_claim_is_created_from_the_template_and_recorded_in_the_pod() {
    let h = start();
    h.create(&RESOURCE_CLAIM_TEMPLATES, NS, &template()).await;
    let pod = h.create(&PODS, NS, &templated("my-pod")).await;
    settle(&h).await;

    let all = claims(&h).await;
    assert_eq!(all.len(), 1);
    let made = &all[0];
    let name = made["metadata"]["name"].as_str().unwrap();
    assert!(name.starts_with("my-pod-my-pod-claim-"), "{name}");
    assert_eq!(
        made["metadata"]["ownerReferences"],
        json!([{"apiVersion": "v1", "kind": "Pod", "name": "my-pod", "uid": &*pod.meta.uid, "controller": true}])
    );
    assert_eq!(
        made["metadata"]["annotations"],
        json!({"note": "kept", POD_CLAIM_NAME_ANNOTATION: "my-pod-claim"})
    );
    assert_eq!(made["metadata"]["labels"], json!({"from": "template"}));
    assert_eq!(made["spec"], template()["spec"]["spec"]);
    assert_eq!(
        statuses(&h, "my-pod").await,
        json!([{"name": "my-pod-claim", "resourceClaimName": name}])
    );
    let stored: Value = h.get(&RESOURCE_CLAIM_TEMPLATES, NS, "my-template").await;
    assert_eq!(stored["spec"], template()["spec"]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_recorded_claim_that_exists_is_left_alone() {
    let h = start();
    h.create(&RESOURCE_CLAIM_TEMPLATES, NS, &template()).await;
    h.create(&PODS, NS, &templated("my-pod")).await;
    settle(&h).await;
    let before = claims(&h).await;
    h.patch(
        &PODS,
        NS,
        "my-pod",
        &json!({"metadata": {"labels": {"touched": "yes"}}}),
    )
    .await;
    settle(&h).await;
    assert_eq!(claims(&h).await, before);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_recorded_claim_that_is_gone_is_created_again() {
    let h = start();
    h.create(&RESOURCE_CLAIM_TEMPLATES, NS, &template()).await;
    h.create(&PODS, NS, &templated("my-pod")).await;
    settle(&h).await;
    let first = claims(&h).await[0]["metadata"]["name"]
        .as_str()
        .unwrap()
        .to_owned();
    h.delete(&RESOURCE_CLAIMS, NS, &first).await;
    settle(&h).await;

    let all = claims(&h).await;
    assert_eq!(all.len(), 1);
    let second = all[0]["metadata"]["name"].as_str().unwrap();
    assert_ne!(second, first);
    assert_eq!(
        statuses(&h, "my-pod").await,
        json!([{"name": "my-pod-claim", "resourceClaimName": second}])
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_missing_template_is_reported_and_the_claim_made_once_it_exists() {
    let h = start();
    h.create(&PODS, NS, &templated("my-pod")).await;
    settle(&h).await;
    assert!(claims(&h).await.is_empty());
    assert!(
        h.events().await.contains(&(
            "FailedResourceClaimCreation".to_owned(),
            "PodResourceClaim my-pod-claim: resource claim template \"my-template\": \
         resourceclaimtemplate.resource.k8s.io \"my-template\" not found"
                .to_owned()
        ))
    );

    h.create(&RESOURCE_CLAIM_TEMPLATES, NS, &template()).await;
    settle(&h).await;
    assert_eq!(claims(&h).await.len(), 1);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_claim_made_earlier_for_the_pod_claim_is_found_by_owner_and_annotation() {
    let h = Harness::new();
    h.create(&RESOURCE_CLAIM_TEMPLATES, NS, &template()).await;
    let pod = h.create(&PODS, NS, &templated("my-pod")).await;
    h.create(&RESOURCE_CLAIMS, NS, &owned_by(claim("made-earlier"), &pod))
        .await;
    let mut h = h;
    let controller = ResourceClaimController::new(&h.ctx);
    h.start(controller.claims());
    h.start(controller);
    settle(&h).await;

    assert_eq!(claims(&h).await.len(), 1);
    assert_eq!(
        statuses(&h, "my-pod").await,
        json!([{"name": "my-pod-claim", "resourceClaimName": "made-earlier"}])
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_recorded_claim_of_another_owner_is_replaced_by_a_new_one() {
    let h = start();
    h.create(&RESOURCE_CLAIMS, NS, &claim("foreign")).await;
    h.create(&RESOURCE_CLAIM_TEMPLATES, NS, &template()).await;
    let mut body = templated("my-pod");
    body["status"] = json!({"resourceClaimStatuses": [
        {"name": "my-pod-claim", "resourceClaimName": "foreign"},
    ]});
    h.create(&PODS, NS, &body).await;
    settle(&h).await;

    let all = claims(&h).await;
    assert_eq!(all.len(), 2);
    let made = all
        .iter()
        .map(|claim| claim["metadata"]["name"].as_str().unwrap())
        .find(|name| *name != "foreign")
        .unwrap();
    assert_eq!(
        statuses(&h, "my-pod").await,
        json!([{"name": "my-pod-claim", "resourceClaimName": made}])
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn pods_without_templates_get_no_claims() {
    let h = start();
    h.create(&RESOURCE_CLAIM_TEMPLATES, NS, &template()).await;
    h.create(&PODS, NS, &pod("plain", json!([]))).await;
    h.create(
        &PODS,
        NS,
        &pod("named", json!([{"name": "a", "resourceClaimName": "mine"}])),
    )
    .await;
    settle(&h).await;
    assert!(claims(&h).await.is_empty());
    assert_eq!(statuses(&h, "named").await, Value::Null);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn only_the_templated_claim_of_a_pod_is_generated() {
    let h = start();
    h.create(&RESOURCE_CLAIM_TEMPLATES, NS, &template()).await;
    h.create(&RESOURCE_CLAIMS, NS, &claim("mine")).await;
    let both = json!([
        {"name": "static", "resourceClaimName": "mine"},
        {"name": "my-pod-claim", "resourceClaimTemplateName": "my-template"},
    ]);
    h.create(&PODS, NS, &pod("my-pod", both)).await;
    settle(&h).await;
    assert_eq!(claims(&h).await.len(), 2);
    let recorded = statuses(&h, "my-pod").await;
    assert_eq!(recorded.as_array().unwrap().len(), 1);
    assert_eq!(recorded[0]["name"], "my-pod-claim");
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_refused_creation_is_reported_and_retried() {
    let h = start();
    h.fail_creates(Some((
        &RESOURCE_CLAIMS,
        Status::conflict(
            &RESOURCE_CLAIMS.group_resource(),
            "fake name",
            "fake conflict",
        ),
    )));
    h.create(&RESOURCE_CLAIM_TEMPLATES, NS, &template()).await;
    h.create(&PODS, NS, &templated("my-pod")).await;
    settle(&h).await;
    assert!(claims(&h).await.is_empty());
    let events = h.events().await;
    assert!(
        events
            .iter()
            .any(|(reason, message)| reason == "FailedResourceClaimCreation"
                && message.starts_with("PodResourceClaim my-pod-claim: create ResourceClaim : ")
                && message.ends_with("fake conflict")),
        "{events:?}"
    );

    h.fail_creates(None);
    h.advance(std::time::Duration::from_secs(60)).await;
    assert_eq!(claims(&h).await.len(), 1);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_reservation_stays_while_its_pod_may_run() {
    let h = start();
    let user = h
        .create(
            &PODS,
            NS,
            &pod(
                "user",
                json!([{"name": "a", "resourceClaimName": "shared"}]),
            ),
        )
        .await;
    let body = reserved(
        structured(claim("shared")),
        &[reference("user", &user.meta.uid)],
    );
    h.create(&RESOURCE_CLAIMS, NS, &body).await;
    settle(&h).await;
    let stored: Value = h.get(&RESOURCE_CLAIMS, NS, "shared").await;
    assert_eq!(stored["status"], body["status"]);
    assert_eq!(stored["metadata"]["finalizers"], json!([FINALIZER]));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_claim_whose_last_consumer_is_gone_is_deallocated() {
    let h = start();
    let body = reserved(
        structured(claim("shared")),
        &[reference("gone", "uid-gone")],
    );
    h.create(&RESOURCE_CLAIMS, NS, &body).await;
    settle(&h).await;
    let stored: Value = h.get(&RESOURCE_CLAIMS, NS, "shared").await;
    assert_eq!(stored["status"].get("allocation"), None);
    assert_eq!(stored["status"]["reservedFor"], json!([]));
    assert_eq!(
        stored["metadata"]
            .get("finalizers")
            .cloned()
            .unwrap_or(json!([])),
        json!([])
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_claim_stays_allocated_while_one_consumer_remains() {
    let h = start();
    let user = h
        .create(
            &PODS,
            NS,
            &pod(
                "user",
                json!([{"name": "a", "resourceClaimName": "shared"}]),
            ),
        )
        .await;
    let mine = reference("user", &user.meta.uid);
    let body = reserved(
        structured(claim("shared")),
        &[mine.clone(), reference("gone", "uid-gone")],
    );
    h.create(&RESOURCE_CLAIMS, NS, &body).await;
    settle(&h).await;
    let stored: Value = h.get(&RESOURCE_CLAIMS, NS, "shared").await;
    assert_eq!(stored["status"]["reservedFor"], json!([mine]));
    assert_eq!(stored["status"]["allocation"], body["status"]["allocation"]);
    assert_eq!(stored["metadata"]["finalizers"], json!([FINALIZER]));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_deleted_claim_without_consumers_is_released() {
    for consumers in [vec![], vec![reference("gone", "uid-gone")]] {
        let h = start();
        h.create(
            &RESOURCE_CLAIMS,
            NS,
            &reserved(structured(claim("shared")), &consumers),
        )
        .await;
        h.delete(&RESOURCE_CLAIMS, NS, "shared").await;
        settle(&h).await;
        assert!(h.try_get(&RESOURCE_CLAIMS, NS, "shared").await.is_none());
        h.stop().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_finished_pod_loses_its_reservation() {
    let h = start();
    let user = h
        .create(
            &PODS,
            NS,
            &pod(
                "user",
                json!([{"name": "a", "resourceClaimName": "shared"}]),
            ),
        )
        .await;
    let foreign = json!({"apiGroup": "foo.com", "resource": "foo", "name": "foo", "uid": "123"});
    let body = reserved(
        allocated(claim("shared")),
        &[reference("user", &user.meta.uid), foreign.clone()],
    );
    h.create(&RESOURCE_CLAIMS, NS, &body).await;
    settle(&h).await;
    h.finish_pod(NS, "user", "Succeeded").await;
    settle(&h).await;
    let stored: Value = h.get(&RESOURCE_CLAIMS, NS, "shared").await;
    assert_eq!(stored["status"]["reservedFor"], json!([foreign]));
    assert_eq!(stored["status"]["allocation"], body["status"]["allocation"]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_claim_without_the_finalizer_keeps_its_allocation() {
    let h = start();
    let user = h
        .create(
            &PODS,
            NS,
            &pod(
                "user",
                json!([{"name": "a", "resourceClaimName": "shared"}]),
            ),
        )
        .await;
    let body = reserved(
        allocated(claim("shared")),
        &[reference("user", &user.meta.uid)],
    );
    h.create(&RESOURCE_CLAIMS, NS, &body).await;
    h.finish_pod(NS, "user", "Failed").await;
    settle(&h).await;
    let stored: Value = h.get(&RESOURCE_CLAIMS, NS, "shared").await;
    assert_eq!(stored["status"]["reservedFor"], json!([]));
    assert_eq!(stored["status"]["allocation"], body["status"]["allocation"]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_pod_deleted_before_scheduling_loses_its_reservation() {
    let h = start();
    let mut body = pod(
        "user",
        json!([{"name": "a", "resourceClaimName": "shared"}]),
    );
    body["metadata"]["finalizers"] = json!(["example.com/hold"]);
    let user = h.create(&PODS, NS, &body).await;
    let reserved_claim = reserved(
        structured(claim("shared")),
        &[reference("user", &user.meta.uid)],
    );
    h.create(&RESOURCE_CLAIMS, NS, &reserved_claim).await;
    settle(&h).await;
    h.delete(&PODS, NS, "user").await;
    settle(&h).await;
    let stored: Value = h.get(&RESOURCE_CLAIMS, NS, "shared").await;
    assert_eq!(stored["status"]["reservedFor"], json!([]));
    assert_eq!(stored["status"].get("allocation"), None);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_removed_pod_loses_its_reservation_and_a_replacement_does_not_inherit_it() {
    let h = start();
    let spec = pod(
        "user",
        json!([{"name": "a", "resourceClaimName": "shared"}]),
    );
    let user = h.create(&PODS, NS, &spec).await;
    let body = reserved(
        structured(claim("shared")),
        &[reference("user", &user.meta.uid)],
    );
    h.create(&RESOURCE_CLAIMS, NS, &body).await;
    settle(&h).await;
    h.delete(&PODS, NS, "user").await;
    h.create(&PODS, NS, &spec).await;
    settle(&h).await;
    let stored: Value = h.get(&RESOURCE_CLAIMS, NS, "shared").await;
    assert_eq!(stored["status"]["reservedFor"], json!([]));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_generated_claim_is_deleted_when_its_pod_is_done() {
    let h = start();
    h.create(&RESOURCE_CLAIM_TEMPLATES, NS, &template()).await;
    let user = h.create(&PODS, NS, &templated("my-pod")).await;
    settle(&h).await;
    let name = claims(&h).await[0]["metadata"]["name"]
        .as_str()
        .unwrap()
        .to_owned();
    let status = reserved(allocated(json!({})), &[reference("my-pod", &user.meta.uid)]);
    h.patch(
        &RESOURCE_CLAIMS,
        NS,
        &name,
        &json!({"status": status["status"]}),
    )
    .await;
    settle(&h).await;
    assert_eq!(claims(&h).await.len(), 1);

    h.finish_pod(NS, "my-pod", "Succeeded").await;
    settle(&h).await;
    assert!(claims(&h).await.is_empty());
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_allocated_claim_is_reserved_for_a_pod_bound_without_the_scheduler() {
    let h = start();
    h.create(&RESOURCE_CLAIMS, NS, &allocated(claim("mine")))
        .await;
    let mut body = pod("bound", json!([{"name": "a", "resourceClaimName": "mine"}]));
    body["spec"]["nodeName"] = "node-1".into();
    let bound = h.create(&PODS, NS, &body).await;
    h.create(
        &PODS,
        NS,
        &pod(
            "pending",
            json!([{"name": "a", "resourceClaimName": "mine"}]),
        ),
    )
    .await;
    settle(&h).await;
    let stored: Value = h.get(&RESOURCE_CLAIMS, NS, "mine").await;
    assert_eq!(
        stored["status"]["reservedFor"],
        json!([reference("bound", &bound.meta.uid)])
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_terminal_pod_reserves_nothing() {
    let h = start();
    h.create(&RESOURCE_CLAIMS, NS, &allocated(claim("mine")))
        .await;
    let mut body = pod("bound", json!([{"name": "a", "resourceClaimName": "mine"}]));
    body["spec"]["nodeName"] = "node-1".into();
    body["status"] = json!({"phase": "Succeeded"});
    h.create(&PODS, NS, &body).await;
    settle(&h).await;
    let stored: Value = h.get(&RESOURCE_CLAIMS, NS, "mine").await;
    assert_eq!(stored["status"].get("reservedFor"), None);
    h.stop().await;
}

#[test]
fn generated_names_keep_part_of_pod_and_claim_when_too_long() {
    assert_eq!(generate_name("my-pod", "gpu"), "my-pod-gpu-");
    let pod = "a".repeat(60);
    let claim = "b".repeat(30);
    let name = generate_name(&pod, &claim);
    assert_eq!(name, format!("{}-{}", "a".repeat(37), "b".repeat(18)));
    assert!(name.len() <= MAX_NAME_BASE);
}
