use std::future::poll_fn;

use serde_json::json;
use v8s_api::proto::decode_message;

use super::*;

fn pod(name: &str, resource_version: &str) -> Arc<Pod> {
    Arc::new(
        serde_json::from_value(json!({
            "metadata": {
                "name": name, "namespace": "ns", "uid": name, "resourceVersion": resource_version,
            },
            "spec": {"containers": [{"name": "c", "image": "i"}]},
            "status": {"conditions": [{"type": "Ready", "status": "True"}]},
        }))
        .unwrap(),
    )
}

fn status(phase: &str) -> PodStatus {
    PodStatus {
        phase: Some(phase.to_owned()),
        ..PodStatus::default()
    }
}

fn decoded(message: &[u8]) -> Value {
    let schema = Tables::builtin().kind("", "v1", "Pod").unwrap();
    decode_message(message, schema).unwrap()
}

fn api() -> PodsApi {
    let pods = Arc::new(PodDirectory::default());
    pods.mark_synced();
    PodsApi::new(Arc::new(PodFeed::default()), pods)
}

async fn next(watch: &mut Watch) -> Option<Result<v1alpha1::WatchPodsEvent, Status>> {
    poll_fn(|context| Pin::new(&mut *watch).poll_next(context)).await
}

async fn told(watch: &mut Watch) -> (EventType, Value) {
    let event = next(watch).await.unwrap().unwrap();
    (event.r#type(), decoded(&event.pod))
}

async fn watch(api: &PodsApi) -> Watch {
    let request = Request::new(v1alpha1::WatchPodsRequest {});
    api.watch_pods(request).await.unwrap().into_inner()
}

#[tokio::test]
async fn nothing_is_said_before_the_pods_are_known() {
    let feed = Arc::new(PodFeed::default());
    let api = PodsApi::new(feed, Arc::new(PodDirectory::default()));
    let listed = api.list_pods(Request::new(v1alpha1::ListPodsRequest {}));
    assert_eq!(listed.await.unwrap_err().code(), Code::FailedPrecondition);
    let watched = api.watch_pods(Request::new(v1alpha1::WatchPodsRequest {}));
    let refused = watched.await.err().unwrap();
    assert_eq!(refused.code(), Code::FailedPrecondition);
}

#[tokio::test]
async fn pods_have_the_status_the_agent_gives_them() {
    let api = api();
    api.feed.know(&pod("b", "1"));
    api.feed
        .generated(&pod("a", "1"), &status("Running"), false);

    let listed = api.list_pods(Request::new(v1alpha1::ListPodsRequest {}));
    let listed = listed.await.unwrap().into_inner().pods;
    let listed: Vec<Value> = listed.iter().map(|pod| decoded(pod)).collect();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0]["metadata"]["name"], "a");
    assert_eq!(listed[0]["spec"]["containers"][0]["image"], "i");
    assert_eq!(listed[0]["status"]["phase"], "Running");
    // Nobody has looked at this one: what the API says of its readiness may be old.
    assert_eq!(listed[1]["status"]["phase"], "Pending");
    let condition = &listed[1]["status"]["conditions"][0];
    assert_eq!(
        (&condition["status"], &condition["reason"]),
        (&json!("False"), &json!("ContainersNotReady"))
    );

    let get = |name: &str| {
        api.get_pod(Request::new(v1alpha1::GetPodRequest {
            pod_uid: name.to_owned(),
        }))
    };
    let got = get("a").await.unwrap().into_inner();
    assert_eq!(decoded(&got.pod)["metadata"]["uid"], "a");
    let missing = get("c").await.unwrap_err();
    assert_eq!(missing.code(), Code::NotFound);
    assert_eq!(missing.message(), "pod with UID c not found");
}

#[tokio::test]
async fn a_watcher_hears_what_happens_after_the_pods_there_are() {
    let api = api();
    api.feed
        .generated(&pod("a", "1"), &status("Pending"), false);
    let mut watch = watch(&api).await;
    let (kind, first) = told(&mut watch).await;
    assert_eq!(
        (kind, &first["metadata"]["name"]),
        (EventType::Added, &json!("a"))
    );
    assert_eq!(told(&mut watch).await.0, EventType::InitialSyncComplete);

    api.feed
        .generated(&pod("a", "2"), &status("Running"), false);
    // The same again is no news.
    api.feed
        .generated(&pod("a", "3"), &status("Running"), false);
    api.feed
        .generated(&pod("b", "1"), &status("Pending"), false);
    api.feed
        .generated(&pod("a", "4"), &status("Succeeded"), true);
    api.feed.generated(&pod("a", "5"), &status("Failed"), true);
    api.feed.forget("a");
    api.feed.forget("b");
    let (kind, changed) = told(&mut watch).await;
    assert_eq!(kind, EventType::Modified);
    assert_eq!(changed["status"]["phase"], "Running");
    assert_eq!(told(&mut watch).await.0, EventType::Added);
    for name in ["a", "b"] {
        let (kind, gone) = told(&mut watch).await;
        assert_eq!(kind, EventType::Deleted);
        assert_eq!(gone["metadata"]["uid"], name);
        assert!(
            gone["spec"]["containers"]
                .as_array()
                .is_none_or(Vec::is_empty)
        );
    }
}

#[tokio::test]
async fn a_watcher_that_does_not_keep_up_is_let_go() {
    let api = api();
    let mut slow = watch(&api).await;
    assert_eq!(told(&mut slow).await.0, EventType::InitialSyncComplete);
    for round in 0..=100 {
        let phase = if round % 2 == 0 { "Pending" } else { "Running" };
        api.feed.generated(&pod("a", "1"), &status(phase), false);
    }
    for _ in 0..100 {
        assert!(next(&mut slow).await.unwrap().is_ok());
    }
    let end = next(&mut slow).await.unwrap().unwrap_err();
    assert_eq!(end.code(), Code::ResourceExhausted);
    assert!(next(&mut slow).await.is_none());
}

#[tokio::test]
async fn requests_are_counted_by_their_outcome() {
    let api = api();
    let _ = api
        .list_pods(Request::new(v1alpha1::ListPodsRequest {}))
        .await;
    drop(watch(&api).await);
    let mut out = Encoder::new(v8s_metrics::Format::Text);
    collect_metrics(&mut out);
    let text = out.finish();
    for (family, code) in [
        ("kubelet_pod_requests_total", "OK"),
        ("kubelet_pod_requests_list_total", "OK"),
        ("kubelet_pod_requests_watch_total", "Canceled"),
    ] {
        let counted = v8s_metrics::parse(&text).map(Result::unwrap).any(|sample| {
            sample.name == family
                && sample.label("server_api_version") == Some("v1alpha1")
                && sample.label("status_code") == Some(code)
        });
        assert!(counted, "{family} {code}: {text}");
    }
}
