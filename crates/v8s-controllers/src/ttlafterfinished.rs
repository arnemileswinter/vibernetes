//! TTL after finished: deletes Jobs `spec.ttlSecondsAfterFinished` seconds after they
//! completed or failed.

use std::sync::{Arc, Weak};
use std::time::Duration;

use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, DeleteOptions, Object, Preconditions, PropagationPolicy};
use v8s_api::ident::ResourceRef;

use crate::framework::resource::JOBS;
use crate::framework::{Clock, Context, Error, Informer, Reconciler};

#[derive(Deserialize)]
struct Job {
    #[serde(default)]
    spec: Option<Spec>,
    #[serde(default)]
    status: Option<JobStatus>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Spec {
    #[serde(default)]
    ttl_seconds_after_finished: Option<i32>,
}

#[derive(Deserialize)]
struct JobStatus {
    #[serde(default)]
    conditions: Option<Vec<Condition>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Condition {
    #[serde(default, rename = "type")]
    type_: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    last_transition_time: Option<Time>,
}

/// When a Job is to be deleted, or `None` for one not to be cleaned up: without a TTL or
/// not finished.
///
/// # Errors
/// When the finished Job does not say when it finished.
fn expiry(job: &Job, namespace: &str, name: &str) -> Result<Option<Timestamp>, Error> {
    let Some(ttl) = job.spec.as_ref().and_then(|s| s.ttl_seconds_after_finished) else {
        return Ok(None);
    };
    let conditions = job.status.as_ref().and_then(|s| s.conditions.as_deref());
    let finished = conditions.unwrap_or_default().iter().find(|condition| {
        matches!(&*condition.type_, "Complete" | "Failed") && condition.status == "True"
    });
    let Some(finished) = finished else {
        return Ok(None);
    };
    let at = finished
        .last_transition_time
        .as_ref()
        .map(|at| at.0)
        .ok_or_else(|| {
            Error::Invalid(format!(
                "unable to find the time when the Job {namespace}/{name} finished"
            ))
        })?;
    at.checked_add(SignedDuration::from_secs(i64::from(ttl)))
        .map(Some)
        .map_err(|error| Error::Invalid(format!("Job {namespace}/{name}: {error}")))
}

fn needs_cleanup(job: &Object) -> bool {
    !job.meta.is_deleting()
        && job
            .decode::<Job>()
            .is_ok_and(|job| !matches!(expiry(&job, "", ""), Ok(None)))
}

pub struct TtlAfterFinishedController {
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    jobs: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
}

impl TtlAfterFinishedController {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("ttl-after-finished-controller"),
            clock: ctx.clock.clone(),
            jobs: ctx.informers.informer(&JOBS),
            queue: WorkQueue::default(),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.jobs.on_change(move |change| {
            if let Some(controller) = weak.upgrade()
                && let Change::Added { key, new } | Change::Updated { key, new, .. } = change
                && needs_cleanup(new)
            {
                controller.queue.add(key.clone());
            }
        });
        controller
    }

    /// Whether the Job is due. One that is not yet is queued for when it will be.
    fn is_expired(&self, key: &ObjectKey, job: &Object) -> Result<bool, Error> {
        if job.meta.is_deleting() {
            return Ok(false);
        }
        let Some(expires) = expiry(&job.decode()?, &key.namespace, &key.name)? else {
            return Ok(false);
        };
        let remaining = expires.duration_since(self.clock.now());
        if remaining <= SignedDuration::ZERO {
            return Ok(true);
        }
        let wait = Duration::try_from(remaining).unwrap_or(Duration::MAX);
        self.queue.add_after(key.clone(), wait);
        Ok(false)
    }

    async fn sync_job(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(cached) = self.jobs.get_key(key) else {
            return Ok(());
        };
        if !self.is_expired(key, &cached)? {
            return Ok(());
        }
        // The TTL may have been changed or removed since the cache was filled.
        let target = ResourceRef::namespaced(JOBS.clone(), &*key.namespace, &*key.name);
        let fresh = match self.client.get(&target).await {
            Ok(fresh) => fresh,
            Err(status) if status.is_not_found() => return Ok(()),
            Err(status) => return Err(status.into()),
        };
        if !self.is_expired(key, &fresh)? {
            return Ok(());
        }
        let options = DeleteOptions {
            preconditions: Preconditions {
                uid: Some(fresh.meta.uid.to_string()),
                resource_version: None,
            },
            propagation_policy: Some(PropagationPolicy::Foreground),
            ..DeleteOptions::default()
        };
        self.client.delete(&target, &options).await?;
        Ok(())
    }
}

impl Reconciler for TtlAfterFinishedController {
    fn name(&self) -> &'static str {
        "ttl-after-finished"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.jobs]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_job(key))
    }
}

#[cfg(test)]
mod tests;
