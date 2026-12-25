//! PodCertificateRequest cleaner: deletes every request some time after it was made,
//! whatever became of it. The kubelet that made it is done with it long before.

use std::sync::Arc;
use std::time::Duration;

use v8s_api::client::{Client, DeleteOptions, Object, Preconditions};
use v8s_api::contain::contained;
use v8s_api::ident::ResourceRef;
use v8s_api::status::Status;
use v8s_api::time::Time;

use crate::framework::resource::POD_CERTIFICATE_REQUESTS;
use crate::framework::{Clock, Context, Informer, Informers, Shutdown};

const COMPONENT: &str = "podcertificaterequest-cleaner-controller";
const POLLING_INTERVAL: Duration = Duration::from_secs(5 * 60);
const LIFETIME_SECONDS: i64 = 15 * 60;

pub struct PodCertificateRequestCleaner {
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    informers: Arc<Informers>,
    requests: Arc<Informer>,
}

impl PodCertificateRequestCleaner {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        Arc::new(Self {
            client: ctx.client_for("podcertificaterequestcleaner"),
            clock: ctx.clock.clone(),
            informers: ctx.informers.clone(),
            requests: ctx.informers.informer(&POD_CERTIFICATE_REQUESTS),
        })
    }

    fn is_expired(&self, request: &Object) -> bool {
        let created = request.meta.creation_timestamp.map_or(0, Time::unix);
        self.clock.now().as_second() >= created + LIFETIME_SECONDS
    }

    async fn delete(&self, request: &Object) -> Result<(), Status> {
        let meta = &request.meta;
        let target = ResourceRef::namespaced(
            POD_CERTIFICATE_REQUESTS.clone(),
            &*meta.namespace,
            &*meta.name,
        );
        let options = DeleteOptions {
            preconditions: Preconditions {
                uid: Some(meta.uid.to_string()),
                resource_version: None,
            },
            ..DeleteOptions::default()
        };
        match self.client.delete(&target, &options).await {
            Err(status) if !status.is_not_found() => Err(status),
            _ => Ok(()),
        }
    }

    async fn sweep(&self) {
        for request in self.requests.list() {
            if !self.is_expired(&request) {
                continue;
            }
            if let Err(status) = self.delete(&request).await {
                let meta = &request.meta;
                tracing::warn!(namespace = %meta.namespace, name = %meta.name, error = %status, "unable to delete a PodCertificateRequest");
            }
        }
    }

    /// Sweeps every five minutes until shutdown.
    pub async fn run(&self, mut shutdown: Shutdown) {
        tokio::select! {
            () = self.informers.wait_synced() => {}
            _ = shutdown.wait_for(|stop| *stop) => return,
        }
        self.informers.begin(COMPONENT);
        loop {
            if let Err(error) = contained(self.sweep()).await {
                tracing::error!(%error, "cleaning PodCertificateRequests");
            }
            tokio::select! {
                () = tokio::time::sleep(POLLING_INTERVAL) => {}
                _ = shutdown.wait_for(|stop| *stop) => return,
            }
        }
    }
}

#[cfg(test)]
mod tests;
