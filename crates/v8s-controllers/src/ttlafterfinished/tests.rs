use serde_json::{Value, json};

use super::*;
use crate::framework::testing::{Harness, START};

fn at(offset: i64) -> Timestamp {
    Timestamp::from_second(START + offset).unwrap()
}

fn job(name: &str, ttl: Option<i32>, finished: Option<(&str, Timestamp)>) -> Value {
    let mut job = json!({
        "apiVersion": "batch/v1", "kind": "Job",
        "metadata": {"name": name, "namespace": "default"},
        "spec": {},
        "status": {"conditions": [{"type": "SuccessCriteriaMet", "status": "True"}]},
    });
    if let Some(ttl) = ttl {
        job["spec"]["ttlSecondsAfterFinished"] = json!(ttl);
    }
    if let Some((condition, time)) = finished {
        job["status"]["conditions"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "type": condition, "status": "True", "lastTransitionTime": time.to_string(),
            }));
    }
    job
}

#[test]
fn expiry_table() {
    let now = at(0);
    // (name, TTL, finished, seconds left)
    let cases = [
        ("unfinished", Some(100), None, None),
        ("completed now, no TTL", None, Some(("Complete", now)), None),
        (
            "completed now, 0s TTL",
            Some(0),
            Some(("Complete", now)),
            Some(0),
        ),
        (
            "completed now, 10s TTL",
            Some(10),
            Some(("Complete", now)),
            Some(10),
        ),
        (
            "completed 10s ago, 15s TTL",
            Some(15),
            Some(("Complete", at(-10))),
            Some(5),
        ),
        ("failed now, no TTL", None, Some(("Failed", now)), None),
        (
            "failed now, 0s TTL",
            Some(0),
            Some(("Failed", now)),
            Some(0),
        ),
        (
            "failed now, 10s TTL",
            Some(10),
            Some(("Failed", now)),
            Some(10),
        ),
        (
            "failed 10s ago, 15s TTL",
            Some(15),
            Some(("Failed", at(-10))),
            Some(5),
        ),
        (
            "suspended is not finished",
            Some(10),
            Some(("Suspended", now)),
            None,
        ),
    ];
    for (name, ttl, finished, left) in cases {
        let job: Job = serde_json::from_value(job("j", ttl, finished)).unwrap();
        let expires = expiry(&job, "default", "j").unwrap();
        assert_eq!(
            expires.map(|expires| expires.duration_since(now).as_secs()),
            left,
            "{name}"
        );
    }
}

#[test]
fn a_condition_that_is_not_true_or_has_no_time_does_not_date_the_finish() {
    let mut pending = job("j", Some(10), Some(("Complete", at(0))));
    pending["status"]["conditions"][1]["status"] = json!("False");
    let pending: Job = serde_json::from_value(pending).unwrap();
    assert_eq!(expiry(&pending, "default", "j").unwrap(), None);

    let mut undated = job("j", Some(10), Some(("Complete", at(0))));
    undated["status"]["conditions"][1]
        .as_object_mut()
        .unwrap()
        .remove("lastTransitionTime");
    let undated: Job = serde_json::from_value(undated).unwrap();
    let error = expiry(&undated, "default", "j").unwrap_err();
    assert_eq!(
        error.to_string(),
        "unable to find the time when the Job default/j finished"
    );
}

async fn is_deleted(h: &Harness, name: &str) -> bool {
    // Nothing collects garbage here: a deleted Job stays, marked, for its dependents.
    match h.try_get(&JOBS, "default", name).await {
        None => true,
        Some(job) => {
            job.meta.is_deleting()
                && job
                    .meta
                    .finalizers
                    .iter()
                    .any(|f| &**f == "foregroundDeletion")
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_finished_job_is_deleted_when_its_ttl_is_over() {
    let mut h = Harness::new();
    h.start(TtlAfterFinishedController::new(&h.ctx));
    let now = h.now();
    h.create(
        &JOBS,
        "default",
        &job("done", Some(10), Some(("Complete", now))),
    )
    .await;
    h.create(
        &JOBS,
        "default",
        &job("failed", Some(0), Some(("Failed", now))),
    )
    .await;
    h.create(&JOBS, "default", &job("running", Some(0), None))
        .await;
    h.create(
        &JOBS,
        "default",
        &job("kept", None, Some(("Complete", now))),
    )
    .await;
    h.settle().await;
    assert!(is_deleted(&h, "failed").await);
    assert!(!is_deleted(&h, "done").await);

    h.advance(Duration::from_secs(9)).await;
    assert!(!is_deleted(&h, "done").await);
    h.advance(Duration::from_secs(1)).await;
    assert!(is_deleted(&h, "done").await);

    h.advance(Duration::from_secs(3600)).await;
    assert!(!is_deleted(&h, "running").await);
    assert!(!is_deleted(&h, "kept").await);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_job_that_finishes_or_gets_a_ttl_later_is_picked_up() {
    let mut h = Harness::new();
    h.start(TtlAfterFinishedController::new(&h.ctx));
    h.create(&JOBS, "default", &job("late", Some(5), None))
        .await;
    h.create(
        &JOBS,
        "default",
        &job("old", None, Some(("Failed", h.now()))),
    )
    .await;
    h.advance(Duration::from_secs(60)).await;
    assert!(!is_deleted(&h, "late").await);

    let finished = json!({"status": {"conditions": [
        {"type": "Complete", "status": "True", "lastTransitionTime": h.now().to_string()},
    ]}});
    h.patch(&JOBS, "default", "late", &finished).await;
    // The Job that finished a minute ago is overdue the moment it gets a TTL.
    h.patch(
        &JOBS,
        "default",
        "old",
        &json!({"spec": {"ttlSecondsAfterFinished": 30}}),
    )
    .await;
    h.settle().await;
    assert!(is_deleted(&h, "old").await);
    assert!(!is_deleted(&h, "late").await);
    h.advance(Duration::from_secs(5)).await;
    assert!(is_deleted(&h, "late").await);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_ttl_taken_away_or_extended_before_it_is_over_counts() {
    let mut h = Harness::new();
    h.start(TtlAfterFinishedController::new(&h.ctx));
    let now = h.now();
    for name in ["removed", "extended"] {
        h.create(
            &JOBS,
            "default",
            &job(name, Some(10), Some(("Complete", now))),
        )
        .await;
    }
    h.advance(Duration::from_secs(5)).await;
    h.patch(
        &JOBS,
        "default",
        "removed",
        &json!({"spec": {"ttlSecondsAfterFinished": null}}),
    )
    .await;
    h.patch(
        &JOBS,
        "default",
        "extended",
        &json!({"spec": {"ttlSecondsAfterFinished": 20}}),
    )
    .await;
    h.advance(Duration::from_secs(10)).await;
    assert!(!is_deleted(&h, "removed").await);
    assert!(!is_deleted(&h, "extended").await);
    h.advance(Duration::from_secs(5)).await;
    assert!(is_deleted(&h, "extended").await);
    assert!(!is_deleted(&h, "removed").await);
    h.stop().await;
}
