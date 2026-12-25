//! CSR cleaner: deletes certificate signing requests nobody needs any more. Issued,
//! denied and failed requests go an hour after that happened, requests nobody decided
//! after a day, and issued ones as soon as their certificate has expired.

use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::api::certificates::v1::CertificateSigningRequest;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::{SignedDuration, Timestamp};
use v8s_api::client::{Client, DeleteOptions, Object, Preconditions};
use v8s_api::contain::contained;
use v8s_api::ident::ResourceRef;

use crate::certificates::{self, APPROVED, DENIED, FAILED, Pki};
use crate::framework::resource::CERTIFICATE_SIGNING_REQUESTS;
use crate::framework::{Clock, Context, Informer, Informers, Shutdown};

const COMPONENT: &str = "certificatesigningrequest-cleaner-controller";
const POLLING_INTERVAL: Duration = Duration::from_secs(3600);
const APPROVED_EXPIRATION: SignedDuration = SignedDuration::from_hours(1);
const DENIED_EXPIRATION: SignedDuration = SignedDuration::from_hours(1);
const PENDING_EXPIRATION: SignedDuration = SignedDuration::from_hours(24);

fn is_older_than(time: Option<&Time>, age: SignedDuration, now: Timestamp) -> bool {
    time.is_some_and(|time| now.duration_since(time.0) > age)
}

/// Why the request is to be deleted, if it is.
fn expired(csr: &CertificateSigningRequest, pki: &dyn Pki, now: Timestamp) -> Option<&'static str> {
    let conditions = certificates::conditions(csr);
    let certificate = certificates::certificate(csr);
    let issued = !certificate.is_empty();
    for condition in conditions {
        let updated = condition.last_update_time.as_ref();
        match condition.type_.as_str() {
            APPROVED if issued && is_older_than(updated, APPROVED_EXPIRATION, now) => {
                return Some("issued long ago");
            }
            DENIED if is_older_than(updated, DENIED_EXPIRATION, now) => {
                return Some("denied long ago");
            }
            FAILED if is_older_than(updated, DENIED_EXPIRATION, now) => {
                return Some("failed long ago");
            }
            APPROVED if issued && pki.expiry(certificate).is_some_and(|expiry| now > expiry) => {
                return Some("certificate expired");
            }
            _ => {}
        }
    }
    let created = csr.metadata.creation_timestamp.as_ref();
    (conditions.is_empty() && is_older_than(created, PENDING_EXPIRATION, now))
        .then_some("pending too long")
}

pub struct CsrCleanerController {
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    informers: Arc<Informers>,
    requests: Arc<Informer>,
    pki: Arc<dyn Pki>,
}

impl CsrCleanerController {
    #[must_use]
    pub fn new(ctx: &Context, pki: Arc<dyn Pki>) -> Arc<Self> {
        Arc::new(Self {
            client: ctx.client_for("certificate-controller"),
            clock: ctx.clock.clone(),
            informers: ctx.informers.clone(),
            requests: ctx.informers.informer(&CERTIFICATE_SIGNING_REQUESTS),
            pki,
        })
    }

    async fn sweep(&self) {
        let now = self.clock.now();
        for request in self.requests.list() {
            // Its certificate is whatever the signer, or who may act as one, wrote there.
            if let Err(error) = contained(self.clean(&request, now)).await {
                let name = &*request.meta.name;
                tracing::error!(name, %error, "looking at a certificate signing request");
            }
        }
    }

    async fn clean(&self, request: &Object, now: Timestamp) {
        let Ok(csr) = request.decode::<CertificateSigningRequest>() else {
            return;
        };
        let Some(reason) = expired(&csr, &*self.pki, now) else {
            return;
        };
        let name = &*request.meta.name;
        tracing::debug!(name, reason, "cleaning certificate signing request");
        let target = ResourceRef::cluster(CERTIFICATE_SIGNING_REQUESTS.clone(), name);
        let options = DeleteOptions {
            preconditions: Preconditions {
                uid: Some(request.meta.uid.to_string()),
                resource_version: None,
            },
            ..DeleteOptions::default()
        };
        match self.client.delete(&target, &options).await {
            Ok(_) => {}
            Err(status) if status.is_not_found() => {}
            Err(status) => {
                tracing::warn!(name, error = %status, "unable to delete certificate signing request");
            }
        }
    }

    /// Sweeps every hour until shutdown.
    pub async fn run(&self, mut shutdown: Shutdown) {
        tokio::select! {
            () = self.informers.wait_synced() => {}
            _ = shutdown.wait_for(|stop| *stop) => return,
        }
        self.informers.begin(COMPONENT);
        loop {
            self.sweep().await;
            tokio::select! {
                () = tokio::time::sleep(POLLING_INTERVAL) => {}
                _ = shutdown.wait_for(|stop| *stop) => return,
            }
        }
    }
}

#[cfg(test)]
mod tests;
