//! CSR signer: issues certificates for approved requests of the built-in signers.
//!
//! - `kubernetes.io/kube-apiserver-client`: any subject; usages must include client auth
//!   and may add digital signature and key encipherment.
//! - `kubernetes.io/kube-apiserver-client-kubelet`, `kubernetes.io/kubelet-serving`: the
//!   shape of a kubelet's request.
//! - `kubernetes.io/legacy-unknown`: anything.
//!
//! A certificate that says its holder is a node, whichever signer it is asked of and
//! whoever approved it, is issued only for a key the node name belongs to: the key is
//! recorded as the node's first.
//!
//! A request that does not fit its signer is marked failed. The lifetime is what
//! `spec.expirationSeconds` asks for, at least ten minutes and at most the signer's.

use std::sync::{Arc, Weak};
use std::time::Duration;

use k8s_openapi::ByteString;
use k8s_openapi::api::certificates::v1::{
    CertificateSigningRequest, CertificateSigningRequestCondition,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client};

use crate::certificates::{
    self, FAILED, KUBE_APISERVER_CLIENT, KUBE_APISERVER_CLIENT_KUBELET, KUBELET_SERVING,
    LEGACY_UNKNOWN, NODE_NETWORK_CLIENT, NodeIdentities, Pki, Refusal, Request, Verdict,
};
use crate::framework::resource::CERTIFICATE_SIGNING_REQUESTS;
use crate::framework::{Clock, Context, Error, Informer, Reconciler, update_status};

/// Twice the time certificates are backdated by.
const MIN_LIFETIME: Duration = Duration::from_secs(600);

fn validate_client(usages: &[String]) -> Result<(), String> {
    let mut has_client_auth = false;
    for usage in usages {
        match usage.as_str() {
            "digital signature" | "key encipherment" => {}
            "client auth" => has_client_auth = true,
            other => return Err(format!("invalid usage for client certificate: {other}")),
        }
    }
    if !has_client_auth {
        return Err("missing required usage for client certificate: client auth".to_owned());
    }
    Ok(())
}

/// Whether the signer is built in, and if so whether the request fits it.
fn validate(signer_name: &str, request: &Request, usages: &[String]) -> Option<Result<(), String>> {
    match signer_name {
        KUBE_APISERVER_CLIENT => Some(validate_client(usages)),
        KUBE_APISERVER_CLIENT_KUBELET => {
            Some(certificates::validate_kubelet_client(request, usages))
        }
        KUBELET_SERVING => Some(certificates::validate_kubelet_serving(request, usages)),
        LEGACY_UNKNOWN => Some(Ok(())),
        NODE_NETWORK_CLIENT => Some(certificates::validate_node_network_client(request, usages)),
        _ => None,
    }
}

fn lifetime(expiration_seconds: Option<i32>, longest: Duration) -> Duration {
    let Some(seconds) = expiration_seconds else {
        return longest;
    };
    let requested = Duration::from_secs(u64::try_from(seconds).unwrap_or(0));
    requested.clamp(MIN_LIFETIME.min(longest), longest)
}

pub struct CsrSigningController {
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    requests: Arc<Informer>,
    pki: Arc<dyn Pki>,
    nodes: Arc<dyn NodeIdentities>,
    longest: Duration,
    queue: WorkQueue<ObjectKey>,
}

impl CsrSigningController {
    /// `longest` is the lifetime of certificates whose request names none or a longer one.
    #[must_use]
    pub fn new(
        ctx: &Context,
        pki: Arc<dyn Pki>,
        nodes: Arc<dyn NodeIdentities>,
        longest: Duration,
    ) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("certificate-controller"),
            clock: ctx.clock.clone(),
            requests: ctx.informers.informer(&CERTIFICATE_SIGNING_REQUESTS),
            pki,
            nodes,
            longest,
            queue: WorkQueue::default(),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.requests.on_change(move |change| {
            if let Some(controller) = weak.upgrade()
                && let Change::Added { key, .. } | Change::Updated { key, .. } = change
            {
                controller.queue.add(key.clone());
            }
        });
        controller
    }

    /// Makes the key of a request the node's when the request names a node; the refusal
    /// when the name belongs to another key.
    async fn bind(
        &self,
        csr: &CertificateSigningRequest,
        request: &Request,
        until: i64,
    ) -> Result<Option<Refusal>, Error> {
        let Some(key) = certificates::key_request(csr, request) else {
            return Ok(None);
        };
        let verdict = self.nodes.bind(&key, until).await;
        match verdict.map_err(|e| Error::Invalid(format!("node {:?}: {e}", key.node)))? {
            Verdict::Fits => Ok(None),
            Verdict::Refused(refusal) => Ok(Some(refusal)),
            Verdict::Unknown => Err(Error::Invalid(format!("node {:?} is unknown", key.node))),
        }
    }

    async fn sync_request(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(cached) = self.requests.get_key(key) else {
            return Ok(());
        };
        let csr: CertificateSigningRequest = cached.decode()?;
        if !certificates::certificate(&csr).is_empty()
            || !certificates::is_approved(&csr)
            || certificates::has_true_condition(&csr, FAILED)
        {
            return Ok(());
        }
        let signer_name = csr.spec.signer_name.as_str();
        if !certificates::SIGNED_SIGNERS.contains(&signer_name) {
            return Ok(());
        }
        let name = &key.name;
        let request = self
            .pki
            .inspect(&csr.spec.request.0)
            .map_err(|e| Error::Invalid(format!("unable to parse csr {name:?}: {e}")))?;
        let usages = certificates::usages(&csr);
        let now = self.clock.now();
        let mut status = csr.status.clone().unwrap_or_default();
        let ttl = lifetime(csr.spec.expiration_seconds, self.longest);

        let refusal = match validate(signer_name, &request, usages) {
            None => return Ok(()),
            Some(Err(message)) => Some(Refusal {
                reason: "SignerValidationFailure",
                message,
            }),
            Some(Ok(())) => {
                let ttl = i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX);
                let until = now.as_second().saturating_add(ttl);
                self.bind(&csr, &request, until).await?
            }
        };
        match refusal {
            Some(Refusal { reason, message }) => {
                status.conditions.get_or_insert_default().push(
                    CertificateSigningRequestCondition {
                        type_: FAILED.to_owned(),
                        status: "True".to_owned(),
                        reason: Some(reason.to_owned()),
                        message: Some(message),
                        last_update_time: Some(Time(now)),
                        last_transition_time: None,
                    },
                );
            }
            None => {
                let certificate = self
                    .pki
                    .sign(signer_name, &csr.spec.request.0, usages, ttl, now)
                    .map_err(|e| Error::Invalid(format!("error auto signing csr: {e}")))?;
                status.certificate = Some(ByteString(certificate));
            }
        }
        update_status(
            &*self.client,
            &CERTIFICATE_SIGNING_REQUESTS,
            &cached,
            &status,
        )
        .await?;
        Ok(())
    }
}

impl Reconciler for CsrSigningController {
    fn name(&self) -> &'static str {
        "csrsigning"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_request(key))
    }
}

#[cfg(test)]
mod tests;
