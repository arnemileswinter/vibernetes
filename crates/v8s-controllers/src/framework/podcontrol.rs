//! Creating and deleting the pods of a controller.

use std::sync::Arc;

use bytes::Bytes;
use serde_json::{Map, Value, json};
use v8s_api::client::{Client, DeleteOptions, Object, Patch, WriteOptions};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::meta::validation::name_is_dns_subdomain;

use super::events::{EventRecorder, EventType};
use super::resource::PODS;
use super::{Error, Owner};

/// The cause the API attaches when it refuses a create because the namespace is going away.
const NAMESPACE_TERMINATING_CAUSE: &str = "NamespaceTerminating";

/// The pod a template describes, controlled by `owner`: the template's labels, annotations,
/// finalizers and spec, named by the server after the owner. The template stays JSON so that
/// every field of it reaches the pod.
///
/// # Errors
/// When the template is not an object or has no labels: such a pod could never be found
/// again by its owner's selector.
pub fn pod_from_template(owner: &Owner<'_>, template: &Value) -> Result<Value, Error> {
    let mut metadata = Map::new();
    for field in ["labels", "annotations", "finalizers"] {
        if let Some(value) = template.pointer(&format!("/metadata/{field}"))
            && !value.is_null()
        {
            metadata.insert(field.to_owned(), value.clone());
        }
    }
    if metadata
        .get("labels")
        .and_then(Value::as_object)
        .is_none_or(Map::is_empty)
    {
        return Err(Error::Invalid("unable to create pods, no labels".into()));
    }
    let mut prefix = format!("{}-", owner.meta.name);
    if !name_is_dns_subdomain(&prefix, true).is_empty() {
        prefix.pop();
    }
    metadata.insert("generateName".to_owned(), prefix.into());
    metadata.insert(
        "ownerReferences".to_owned(),
        json!([owner.controller_reference()]),
    );
    Ok(json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": metadata,
        "spec": template.get("spec").cloned().unwrap_or_else(|| json!({})),
    }))
}

#[derive(Clone)]
pub struct PodControl {
    client: Arc<dyn Client>,
    events: EventRecorder,
}

impl PodControl {
    #[must_use]
    pub fn new(client: Arc<dyn Client>, events: EventRecorder) -> Self {
        Self { client, events }
    }

    /// Creates a pod from the owner's template after `customize` had its say, and records
    /// the outcome as an event on the owner.
    ///
    /// # Errors
    /// The API's refusal, or a template no pod can be made from.
    pub async fn create(
        &self,
        owner: &Owner<'_>,
        template: &Value,
        customize: impl FnOnce(&mut Value) + Send,
    ) -> Result<Object, Error> {
        let mut pod = pod_from_template(owner, template)?;
        customize(&mut pod);
        let scope = ResourceScope::namespaced(PODS.clone(), &*owner.meta.namespace);
        let body = Bytes::from(pod.to_string());
        match self
            .client
            .create(&scope, body, &WriteOptions::default())
            .await
        {
            Ok(created) => {
                self.events.event(
                    owner,
                    EventType::Normal,
                    "SuccessfulCreate",
                    format!("Created pod: {}", created.meta.name),
                );
                Ok(created)
            }
            Err(status) => {
                if status.cause(NAMESPACE_TERMINATING_CAUSE).is_none() {
                    self.events.event(
                        owner,
                        EventType::Warning,
                        "FailedCreate",
                        format!("Error creating: {status}"),
                    );
                }
                Err(status.into())
            }
        }
    }

    /// Deletes a pod of the owner and records the outcome as an event on the owner.
    ///
    /// # Errors
    /// The API's refusal, "not found" included: the caller decides whether a pod that is
    /// already gone is a failure.
    pub async fn delete(&self, owner: &Owner<'_>, name: &str) -> Result<(), Error> {
        let target = ResourceRef::namespaced(PODS.clone(), &*owner.meta.namespace, name);
        match self.client.delete(&target, &DeleteOptions::default()).await {
            Ok(_) => {
                self.events.event(
                    owner,
                    EventType::Normal,
                    "SuccessfulDelete",
                    format!("Deleted pod: {name}"),
                );
                Ok(())
            }
            Err(status) => {
                if !status.is_not_found() {
                    self.events.event(
                        owner,
                        EventType::Warning,
                        "FailedDelete",
                        format!("Error deleting: {status}"),
                    );
                }
                Err(status.into())
            }
        }
    }

    /// # Errors
    /// The API's refusal.
    pub async fn patch(&self, namespace: &str, name: &str, patch: &Value) -> Result<Object, Error> {
        let target = ResourceRef::namespaced(PODS.clone(), namespace, name);
        Ok(self
            .client
            .patch(
                &target,
                Patch::merge(patch.to_string()),
                &WriteOptions::default(),
            )
            .await?)
    }
}

/// Calls `action` with 0, 1, … up to `count` times in batches of `initial`, twice that, four
/// times that and so on, and stops after the first batch in which a call failed. Returns the
/// number of successes and the first error. A controller that would fail every create, on
/// quota for instance, so makes a few calls instead of `count`.
pub async fn slow_start_batch<F, Fut>(
    count: usize,
    initial: usize,
    mut action: F,
) -> (usize, Option<Error>)
where
    F: FnMut(usize) -> Fut,
    Fut: Future<Output = Result<(), Error>>,
{
    let mut successes = 0;
    let mut started = 0;
    let mut batch = count.min(initial);
    while batch > 0 {
        let mut failure = None;
        for index in started..started + batch {
            match action(index).await {
                Ok(()) => successes += 1,
                Err(error) => failure = failure.or(Some(error)),
            }
        }
        if failure.is_some() {
            return (successes, failure);
        }
        started += batch;
        batch = (2 * batch).min(count - started);
    }
    (successes, None)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use v8s_api::meta::ObjectMeta;

    use super::*;
    use crate::framework::resource::REPLICA_SETS;

    fn meta(name: &str) -> ObjectMeta {
        ObjectMeta::from_json(
            json!({"metadata": {"name": name, "namespace": "ns", "uid": "u1"}})
                .to_string()
                .as_bytes(),
        )
        .unwrap()
    }

    fn owner(meta: &ObjectMeta) -> Owner<'_> {
        Owner {
            resource: &REPLICA_SETS,
            api_version: "apps/v1",
            kind: "ReplicaSet",
            meta,
        }
    }

    #[test]
    fn a_pod_takes_everything_from_its_template() {
        let template = json!({
            "metadata": {
                "labels": {"app": "web"},
                "annotations": {"a": "b"},
                "finalizers": ["example.com/f"],
                "name": "ignored",
            },
            "spec": {"containers": [{"name": "c", "image": "i"}], "futureField": {"kept": true}},
        });
        let meta = meta("frontend");
        let pod = pod_from_template(&owner(&meta), &template).unwrap();
        assert_eq!(
            pod,
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "labels": {"app": "web"},
                    "annotations": {"a": "b"},
                    "finalizers": ["example.com/f"],
                    "generateName": "frontend-",
                    "ownerReferences": [{
                        "apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "frontend",
                        "uid": "u1", "controller": true, "blockOwnerDeletion": true,
                    }],
                },
                "spec": {"containers": [{"name": "c", "image": "i"}], "futureField": {"kept": true}},
            })
        );
    }

    #[test]
    fn a_template_without_labels_makes_no_pod() {
        let meta = meta("frontend");
        for template in [json!({"spec": {}}), json!({"metadata": {"labels": {}}})] {
            let error = pod_from_template(&owner(&meta), &template).unwrap_err();
            assert_eq!(error.to_string(), "unable to create pods, no labels");
        }
    }

    async fn batches(count: usize, fail_at: Option<usize>) -> (Vec<usize>, usize, bool) {
        let calls = RefCell::new(Vec::new());
        let (successes, error) = slow_start_batch(count, 1, |index| {
            calls.borrow_mut().push(index);
            async move {
                if Some(index) == fail_at {
                    Err(Error::Invalid("boom".into()))
                } else {
                    Ok(())
                }
            }
        })
        .await;
        (calls.into_inner(), successes, error.is_some())
    }

    #[tokio::test]
    async fn batches_double_until_done_or_a_batch_fails() {
        assert_eq!(batches(0, None).await, (vec![], 0, false));
        assert_eq!(batches(10, None).await, ((0..10).collect(), 10, false));
        // Batches are [0], [1, 2], [3..7]: a failure at 1 still finishes its batch.
        assert_eq!(batches(10, Some(1)).await, (vec![0, 1, 2], 2, true));
        assert_eq!(batches(10, Some(0)).await, (vec![0], 0, true));
        assert_eq!(batches(10, Some(4)).await, ((0..7).collect(), 6, true));
    }
}
