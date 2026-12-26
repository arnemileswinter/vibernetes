//! Writes a pod's status to the API and removes the pod object once it has terminated.

use std::collections::BTreeMap;

use bytes::Bytes;
use k8s_openapi::api::core::v1::{Pod, PodStatus};
use serde_json::{Map, Value, json};
use v8s_api::client::{Client, DeleteOptions, Preconditions, WriteOptions};
use v8s_api::ident::ResourceScope;
use v8s_api::status::Status;

use super::directory::TERMINATION_BY_KUBELET;
use super::runtime_pod::{name, namespace, uid};
use super::static_pods;
use super::status::is_owned_condition;
use crate::api::PODS;

const CONFLICT_RETRIES: usize = 3;

/// The status fields the agent decides; everything else in a pod's status is left as found.
const OWNED_FIELDS: [&str; 16] = [
    "phase",
    "conditions",
    "message",
    "reason",
    "hostIP",
    "hostIPs",
    "podIP",
    "podIPs",
    "startTime",
    "initContainerStatuses",
    "containerStatuses",
    "ephemeralContainerStatuses",
    "qosClass",
    "observedGeneration",
    "resources",
    "allocatedResources",
];

/// How a pod ended by the word of its status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct End {
    pub phase: String,
    pub reason: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Published {
    Written,
    /// The API had it already.
    UpToDate,
    /// The pod is gone from the API, or another pod took its name.
    Gone,
    /// Nothing was written: somebody else has ended the pod, and that is final.
    Ended(End),
}

pub(crate) fn is_terminal(phase: Option<&str>) -> bool {
    matches!(phase, Some("Succeeded" | "Failed"))
}

fn end(status: &Value) -> Option<End> {
    let field = |field: &str| text(status, field).map(str::to_owned);
    let phase = field("phase").filter(|phase| is_terminal(Some(phase)))?;
    Some(End {
        phase,
        reason: field("reason"),
        message: field("message"),
    })
}

/// `DisruptionTarget` belongs to whoever disrupts the pod; the agent writes it only when
/// it is the one.
fn is_own_disruption(condition: &Value) -> bool {
    condition.get("type").and_then(Value::as_str) == Some("DisruptionTarget")
        && condition.get("reason").and_then(Value::as_str) == Some(TERMINATION_BY_KUBELET)
}

/// By this condition the scheduler says that there is room for the deferred resize of the
/// pod. The agent takes it back once it has acted on it.
fn is_evaluation(type_: Option<&str>, reason: Option<&str>) -> bool {
    type_ == Some("SchedulerEvaluationCompleted") && reason == Some("DeferredPodResize")
}

/// Whether the scheduler has found room for the pod's deferred resize.
pub(crate) fn is_evaluated(pod: &Pod) -> bool {
    let conditions = pod.status.as_ref().and_then(|s| s.conditions.as_ref());
    conditions
        .into_iter()
        .flatten()
        .any(|c| is_evaluation(Some(&c.type_), c.reason.as_deref()) && c.status == "True")
}

/// Whether the scheduler still speaks of a resize that `status` does not have deferred.
pub(crate) fn evaluation_outlived(pod: &Pod, status: &PodStatus) -> bool {
    let mut conditions = status.conditions.iter().flatten();
    is_evaluated(pod)
        && !conditions
            .any(|c| c.type_ == "PodResizePending" && c.reason.as_deref() == Some("Deferred"))
}

fn text<'a>(object: &'a Value, field: &str) -> Option<&'a str> {
    object.get(field).and_then(Value::as_str)
}

fn is_resize_deferred(status: &Map<String, Value>) -> bool {
    let conditions = status.get("conditions").and_then(Value::as_array);
    conditions.into_iter().flatten().any(|c| {
        text(c, "type") == Some("PodResizePending") && text(c, "reason") == Some("Deferred")
    })
}

fn merge(current: &mut Map<String, Value>, wanted: Map<String, Value>, refuted: bool) {
    let evaluation_holds = !refuted && is_resize_deferred(&wanted);
    let mut conditions: Vec<Value> = current
        .get("conditions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|c| {
            c.get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| !is_owned_condition(t))
                && (evaluation_holds || !is_evaluation(text(c, "type"), text(c, "reason")))
        })
        .cloned()
        .collect();
    for field in OWNED_FIELDS {
        current.remove(field);
    }
    for (field, value) in wanted {
        if field == "conditions" {
            for condition in value.as_array().into_iter().flatten() {
                let type_ = condition.get("type").and_then(Value::as_str);
                if type_.is_some_and(is_owned_condition) {
                    conditions.push(condition.clone());
                } else if is_own_disruption(condition) {
                    conditions.retain(|c| c.get("type") != condition.get("type"));
                    conditions.push(condition.clone());
                }
            }
        } else if OWNED_FIELDS.contains(&field.as_str()) {
            current.insert(field, value);
        }
    }
    current.insert("conditions".to_owned(), Value::Array(conditions));
}

/// Takes out what is empty: a list or an object without content says no more than its
/// absence, and which of both comes back is up to the API server.
fn drop_empty(value: &mut Value) {
    let is_empty = |value: &Value| match value {
        Value::Null => true,
        Value::Array(list) => list.is_empty(),
        Value::Object(map) => map.is_empty(),
        _ => false,
    };
    match value {
        Value::Array(list) => list.iter_mut().for_each(drop_empty),
        Value::Object(map) => map.retain(|_, value| {
            drop_empty(value);
            !is_empty(value)
        }),
        _ => {}
    }
}

/// What the agent decides in `status`: its fields, and its conditions by type, without
/// their times.
fn owned(status: &PodStatus) -> serde_json::Result<(Value, BTreeMap<&str, Value>)> {
    let conditions = status.conditions.iter().flatten();
    let conditions = conditions
        .filter(|c| is_owned_condition(&c.type_))
        .map(|c| {
            let said = json!([c.status, c.reason, c.message, c.observed_generation]);
            (c.type_.as_str(), said)
        })
        .collect();
    let mut fields: Map<String, Value> =
        serde_json::to_value(status).and_then(serde_json::from_value)?;
    fields.retain(|field, _| field != "conditions" && OWNED_FIELDS.contains(&field.as_str()));
    let mut fields = Value::Object(fields);
    drop_empty(&mut fields);
    Ok((fields, conditions))
}

/// Whether `pod`, as it is in the API, says something else than `status` of what the agent
/// decides. What others put into the status is not looked at.
pub(crate) fn is_contradicted(pod: &Pod, status: &PodStatus) -> bool {
    let own_disruption = |status: &PodStatus| {
        let mut conditions = status.conditions.iter().flatten();
        conditions.any(|c| {
            c.type_ == "DisruptionTarget"
                && c.status == "True"
                && c.reason.as_deref() == Some(TERMINATION_BY_KUBELET)
        })
    };
    let nothing = PodStatus::default();
    let shown = pod.status.as_ref().unwrap_or(&nothing);
    if own_disruption(status) && !own_disruption(shown) {
        return true;
    }
    match (owned(shown), owned(status)) {
        (Ok(shown), Ok(wanted)) => shown != wanted,
        _ => false,
    }
}

/// Makes `status` the status of the pod `object`, keeping what other writers put there,
/// except the scheduler's word that a deferred resize has room when that is `refuted` or
/// no resize is deferred any more.
pub(crate) fn set_status(
    object: &mut Map<String, Value>,
    status: &PodStatus,
    refuted: bool,
) -> serde_json::Result<()> {
    let wanted: Map<String, Value> =
        serde_json::to_value(status).and_then(serde_json::from_value)?;
    let mut merged = match object.remove("status") {
        Some(Value::Object(map)) => map,
        _ => Map::new(),
    };
    merge(&mut merged, wanted, refuted);
    object.insert("status".to_owned(), Value::Object(merged));
    Ok(())
}

/// Makes `status` the status of `pod` in the API, by the rules of [`set_status`].
pub(crate) async fn publish(
    client: &dyn Client,
    pod: &Pod,
    status: &PodStatus,
    refuted: bool,
) -> Result<Published, Status> {
    let target = ResourceScope::namespaced(PODS, namespace(pod)).object(name(pod));
    let mut attempt = 0;
    loop {
        let current = match client.get(&target).await {
            Ok(object) => object,
            Err(error) if error.is_not_found() => return Ok(Published::Gone),
            Err(error) => return Err(error),
        };
        let mut object: Map<String, Value> = serde_json::from_slice(&current.bytes)
            .map_err(|e| Status::bad_request(format!("decoding pod: {e}")))?;
        // A static pod's status goes into the mirror pod that shows it.
        let is_it = match static_pods::config_hash(pod) {
            Some(hash) => {
                object
                    .get("metadata")
                    .and_then(|m| m.pointer("/annotations"))
                    .and_then(|a| a.get(static_pods::CONFIG_MIRROR_ANNOTATION))
                    .and_then(Value::as_str)
                    == Some(hash)
            }
            None => &*current.meta.uid == uid(pod),
        };
        if !is_it {
            return Ok(Published::Gone);
        }
        let before = object.get("status").cloned();
        // A mirror pod decides nothing: its static pod runs on.
        if !static_pods::is_static(pod)
            && !is_terminal(status.phase.as_deref())
            && let Some(end) = before.as_ref().and_then(end)
        {
            return Ok(Published::Ended(end));
        }
        set_status(&mut object, status, refuted)
            .map_err(|e| Status::bad_request(format!("encoding pod status: {e}")))?;
        if object.get("status") == before.as_ref() {
            return Ok(Published::UpToDate);
        }
        let body = serde_json::to_vec(&object)
            .map(Bytes::from)
            .map_err(|e| Status::bad_request(format!("encoding pod: {e}")))?;
        let written = client
            .update(
                &target.clone().subresource("status"),
                body,
                &WriteOptions::default(),
            )
            .await;
        match written {
            Ok(_) => return Ok(Published::Written),
            Err(error) if error.is_not_found() => return Ok(Published::Gone),
            Err(error) if error.is_conflict() && attempt < CONFLICT_RETRIES => attempt += 1,
            Err(error) => return Err(error),
        }
    }
}

/// Removes the pod object now that its containers have stopped: a deletion with no grace
/// left, bound to this very pod.
pub(crate) async fn delete(client: &dyn Client, pod: &Pod) -> Result<(), Status> {
    let target = ResourceScope::namespaced(PODS, namespace(pod)).object(name(pod));
    let options = DeleteOptions {
        grace_period_seconds: Some(0),
        preconditions: Preconditions {
            uid: Some(uid(pod).to_owned()),
            resource_version: None,
        },
        ..DeleteOptions::default()
    };
    match client.delete(&target, &options).await {
        Err(error) if !error.is_not_found() && !error.is_conflict() => Err(error),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use v8s_api::client::fake::FakeClient;

    use super::*;
    use crate::pod::every_field;

    async fn create_pod(client: &FakeClient) -> Pod {
        let body = json!({"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "p", "namespace": "ns"},
            "spec": {"containers": [{"name": "a", "image": "busybox"}]}});
        let created = client
            .create(
                &ResourceScope::namespaced(PODS, "ns"),
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
        created.decode().unwrap()
    }

    async fn stored(client: &FakeClient) -> Value {
        let target = ResourceScope::namespaced(PODS, "ns").object("p");
        serde_json::from_slice(&client.get(&target).await.unwrap().bytes).unwrap()
    }

    fn status(value: Value) -> PodStatus {
        serde_json::from_value(value).unwrap()
    }

    #[tokio::test]
    async fn keeps_foreign_fields_and_conditions() {
        let client = FakeClient::new();
        let pod = create_pod(&client).await;
        let foreign = json!({"metadata": {"name": "p", "namespace": "ns", "resourceVersion": stored(&client).await["metadata"]["resourceVersion"]},
            "status": {"nominatedNodeName": "n2", "futureField": {"x": 1}, "podIP": "10.9.9.9",
                "conditions": [{"type": "example.com/gate", "status": "True"}, {"type": "Ready", "status": "True"}]}});
        let target = ResourceScope::namespaced(PODS, "ns")
            .object("p")
            .subresource("status");
        let mut full = stored(&client).await;
        full["status"] = foreign["status"].clone();
        client
            .update(
                &target,
                Bytes::from(full.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();

        let wanted = status(json!({"phase": "Running",
            "conditions": [{"type": "Ready", "status": "False"}, {"type": "example.com/gate", "status": "False"}]}));
        assert_eq!(
            publish(&client, &pod, &wanted, false).await.unwrap(),
            Published::Written
        );
        let got = stored(&client).await;
        assert_eq!(got["status"]["phase"], "Running");
        assert_eq!(got["status"]["nominatedNodeName"], "n2");
        assert_eq!(got["status"]["futureField"]["x"], 1);
        assert!(got["status"].get("podIP").is_none());
        assert_eq!(
            got["status"]["conditions"],
            json!([{"type": "example.com/gate", "status": "True"}, {"type": "Ready", "status": "False"}])
        );

        let revision = client.revision();
        assert_eq!(
            publish(&client, &pod, &wanted, false).await.unwrap(),
            Published::UpToDate
        );
        assert_eq!(
            client.revision(),
            revision,
            "an unchanged status is not written"
        );
    }

    #[test]
    fn no_field_of_a_pod_is_lost_with_a_new_status() {
        let given = every_field::pod();
        let mut object = given.as_object().unwrap().clone();
        set_status(&mut object, &status(given["status"].clone()), false).unwrap();
        assert_eq!(Value::Object(object), given);
    }

    #[test]
    fn the_schedulers_word_on_a_resize_stands_until_it_is_acted_on() {
        let evaluation = json!({"type": "SchedulerEvaluationCompleted", "status": "True",
            "reason": "DeferredPodResize"});
        let left = |pending: Value, refuted: bool| {
            let object = |value: Value| value.as_object().unwrap().clone();
            let mut current = object(json!({"conditions": [evaluation]}));
            merge(
                &mut current,
                object(json!({"conditions": pending})),
                refuted,
            );
            let conditions = current["conditions"].as_array().unwrap();
            conditions.contains(&evaluation)
        };
        let pending = |reason: &str| json!([{"type": "PodResizePending", "status": "True", "reason": reason}]);
        assert!(left(pending("Deferred"), false));
        assert!(!left(pending("Deferred"), true));
        assert!(!left(pending("Infeasible"), false));
        assert!(!left(json!([]), false));
    }

    #[test]
    fn only_what_the_agent_decides_contradicts_its_status() {
        let ours = json!({"phase": "Running", "podIP": "10.0.0.7", "resources": {},
            "containerStatuses": [{"name": "a", "ready": true, "restartCount": 0,
                "image": "i", "imageID": "", "state": {"running": {}}}],
            "conditions": [
                {"type": "Ready", "status": "True", "lastTransitionTime": "2026-01-01T00:00:00Z"},
                {"type": "ContainersReady", "status": "True"}]});
        let contradicted = |change: &dyn Fn(&mut Value)| {
            let mut shown = ours.clone();
            change(&mut shown);
            let pod = serde_json::from_value(json!({"metadata": {}, "status": shown})).unwrap();
            is_contradicted(&pod, &status(ours.clone()))
        };
        assert!(!contradicted(&|_| {}));
        assert!(!contradicted(&|s| {
            let conditions = s["conditions"].as_array_mut().unwrap();
            conditions.reverse();
            conditions[1]["lastTransitionTime"] = json!("2026-02-02T00:00:00Z");
            for foreign in ["example.com/gate", "DisruptionTarget"] {
                conditions.push(json!({"type": foreign, "status": "True"}));
            }
            s["nominatedNodeName"] = json!("n2");
            s["resourceClaimStatuses"] = json!([{"name": "c"}]);
            s["ephemeralContainerStatuses"] = json!([]);
            s.as_object_mut().unwrap().remove("resources");
        }));

        assert!(contradicted(
            &|s| s["conditions"][0]["status"] = json!("False")
        ));
        assert!(contradicted(
            &|s| s["conditions"][0]["reason"] = json!("Other")
        ));
        assert!(contradicted(&|s| {
            s["conditions"].as_array_mut().unwrap().remove(1);
        }));
        assert!(contradicted(&|s| {
            let resize = json!({"type": "PodResizePending", "status": "True"});
            s["conditions"].as_array_mut().unwrap().push(resize);
        }));
        assert!(contradicted(&|s| s["podIP"] = json!("10.0.0.8")));
        assert!(contradicted(&|s| {
            s["containerStatuses"][0]["ready"] = json!(false);
        }));
        assert!(contradicted(&|s| *s = json!({})));
    }

    #[test]
    fn a_disruption_of_the_agent_has_to_be_told() {
        let disruption = |reason: &str| json!({"conditions": [{"type": "DisruptionTarget", "status": "True", "reason": reason}]});
        let shown = |shown: Value| -> Pod {
            serde_json::from_value(json!({"metadata": {}, "status": shown})).unwrap()
        };
        let ours = status(disruption(TERMINATION_BY_KUBELET));
        assert!(is_contradicted(&shown(json!({})), &ours));
        assert!(!is_contradicted(
            &shown(disruption(TERMINATION_BY_KUBELET)),
            &ours
        ));
        let theirs = shown(disruption("PreemptionByScheduler"));
        assert!(!is_contradicted(&theirs, &status(json!({}))));
    }

    #[tokio::test]
    async fn the_end_of_a_pod_is_not_undone() {
        let client = FakeClient::new();
        let pod = create_pod(&client).await;
        let failed = status(json!({"phase": "Failed", "reason": "Marked"}));
        let written = publish(&client, &pod, &failed, false).await.unwrap();
        assert_eq!(written, Published::Written);
        let revision = client.revision();
        let running = status(json!({"phase": "Running"}));
        let end = End {
            phase: "Failed".to_owned(),
            reason: Some("Marked".to_owned()),
            message: None,
        };
        assert_eq!(
            publish(&client, &pod, &running, false).await.unwrap(),
            Published::Ended(end)
        );
        assert_eq!(client.revision(), revision);
    }

    #[tokio::test]
    async fn gone_pods_are_reported() {
        let client = FakeClient::new();
        let mut pod = create_pod(&client).await;
        pod.metadata.uid = Some("someone-else".to_owned());
        let wanted = status(json!({"phase": "Running"}));
        assert_eq!(
            publish(&client, &pod, &wanted, false).await.unwrap(),
            Published::Gone
        );
        pod.metadata.name = Some("absent".to_owned());
        assert_eq!(
            publish(&client, &pod, &wanted, false).await.unwrap(),
            Published::Gone
        );
        delete(&client, &pod).await.unwrap();
    }
}
