//! Credentials for `podCertificate` projections: a key generated on the node, a
//! PodCertificateRequest that asks the projection's signer for a certificate to it, and
//! the issued chain, replaced by a new key and certificate when the signer says it is
//! time.
//!
//! Nothing survives a restart of the agent: every projection then gets a new key.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use k8s_openapi::api::certificates::v1::PodCertificateRequest;
use k8s_openapi::api::core::v1::{Pod, PodCertificateProjection};
use serde_json::{Value, json};
use v8s_api::client::{Client, WriteOptions};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::status::Status;
use v8s_crypto::alg::RequestKeyType;
use v8s_crypto::csr;

use super::pem;
use crate::Clock;
use crate::api::{NODES, POD_CERTIFICATE_REQUESTS, SERVICE_ACCOUNTS};

/// A request that the API does not know this long after its creation was deleted.
const ASSUME_DELETED_SECONDS: i64 = 600;
/// Spreads the requests of projections that would otherwise refresh together.
const MAX_JITTER_SECONDS: u64 = 300;
/// How long a pod's start waits for its first certificate before it reports the volume
/// as not ready and tries again.
const FIRST_ISSUANCE_WAIT: Duration = Duration::from_secs(5);
const POLL_MIN: Duration = Duration::from_millis(100);
const POLL_MAX: Duration = Duration::from_secs(1);
/// How soon a projection that waits for its next certificate is looked at again.
const REFRESH_POLL_SECONDS: i64 = 10;

#[derive(Debug, thiserror::Error)]
pub(crate) enum PodCertificateError {
    #[error("credential bundle is not issued yet")]
    NotIssuedYet,
    #[error("PodCertificateRequest was permanently denied: reason={reason:?} message={message:?}")]
    Denied { reason: String, message: String },
    #[error("PodCertificateRequest was permanently failed: reason={reason:?} message={message:?}")]
    Failed { reason: String, message: String },
    #[error("PodCertificateRequest {0:?} appears to have been deleted")]
    Deleted(String),
    #[error("while generating keypair: unknown key type {0:?}")]
    UnknownKeyType(String),
    #[error("while generating keypair: {0}")]
    KeyGeneration(String),
    #[error("while fetching service account: {0}")]
    ServiceAccount(Status),
    #[error("while getting node object: {0}")]
    Node(Status),
    #[error("while creating PodCertificateRequest: {0}")]
    Create(Status),
    #[error("while getting PodCertificateRequest {name:?}: {status}")]
    Get { name: String, status: Status },
}

/// What a projection writes into its volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Credentials {
    /// The private key as a PEM `PRIVATE KEY` block.
    pub key: Vec<u8>,
    /// The certificate chain as PEM `CERTIFICATE` blocks, leaf first.
    pub chain: Vec<u8>,
    /// Seconds after which the projection wants to be looked at again.
    pub refresh_in: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    pod_uid: String,
    volume: String,
    source: usize,
}

struct Issued {
    key: Vec<u8>,
    chain: Vec<u8>,
    begin_refresh_at: i64,
}

/// A request that has been created and not yet answered.
struct Pending {
    key: Vec<u8>,
    name: String,
    abandon_at: i64,
}

enum State {
    Initial,
    Wait(Pending),
    Denied { reason: String, message: String },
    Failed { reason: String, message: String },
    Fresh(Issued),
    WaitRefresh(Issued, Pending),
}

struct Record {
    source: PodCertificateProjection,
    state: State,
}

enum Outcome {
    Pending,
    Issued {
        chain: Vec<u8>,
        begin_refresh_at: i64,
    },
    Denied {
        reason: String,
        message: String,
    },
    Failed {
        reason: String,
        message: String,
    },
    /// Absent for longer than a created request can be.
    Gone,
}

pub(crate) struct PodCertificates {
    client: Arc<dyn Client>,
    clock: Clock,
    /// One record per projection of the pods on this node.
    records: Mutex<HashMap<Key, Record>>,
    jitter: RandomState,
    max_jitter_seconds: u64,
}

fn key_type(name: &str) -> Result<RequestKeyType, PodCertificateError> {
    Ok(match name {
        "ED25519" => RequestKeyType::Ed25519,
        "ECDSAP256" => RequestKeyType::EcdsaP256,
        "ECDSAP384" => RequestKeyType::EcdsaP384,
        "ECDSAP521" => RequestKeyType::EcdsaP521,
        "RSA3072" => RequestKeyType::Rsa3072,
        "RSA4096" => RequestKeyType::Rsa4096,
        "MLDSA44" => RequestKeyType::MlDsa44,
        "MLDSA65" => RequestKeyType::MlDsa65,
        "MLDSA87" => RequestKeyType::MlDsa87,
        other => return Err(PodCertificateError::UnknownKeyType(other.to_owned())),
    })
}

/// The certificates of `chain` without headers or anything between them.
/// The object without the fields that have no value: an optional field is left out,
/// never sent as `null`.
fn without_absent(value: Value) -> Value {
    match value {
        Value::Object(fields) => Value::Object(
            fields
                .into_iter()
                .filter(|(_, value)| !value.is_null())
                .map(|(name, value)| (name, without_absent(value)))
                .collect(),
        ),
        other => other,
    }
}

fn clean_chain(chain: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for certificate in pem::blocks(chain) {
        pem::encode("CERTIFICATE", &certificate, &mut out);
    }
    out
}

impl PodCertificates {
    pub(crate) fn new(client: Arc<dyn Client>, clock: Clock) -> Self {
        Self {
            client,
            clock,
            records: Mutex::new(HashMap::new()),
            jitter: RandomState::new(),
            max_jitter_seconds: MAX_JITTER_SECONDS,
        }
    }

    #[cfg(test)]
    pub(crate) fn without_jitter(mut self) -> Self {
        self.max_jitter_seconds = 0;
        self
    }

    fn jitter_seconds(&self, request: &str) -> i64 {
        if self.max_jitter_seconds == 0 {
            return 0;
        }
        i64::try_from(self.jitter.hash_one(request) % self.max_jitter_seconds).unwrap_or(0)
    }

    /// Drops what is held for the projections of a pod that left the node.
    pub(crate) fn forget(&self, pod_uid: &str) {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|key, _| key.pod_uid != pod_uid);
    }

    async fn uid_of(&self, target: &ResourceRef) -> Result<String, Status> {
        Ok(self.client.get(target).await?.meta.uid.to_string())
    }

    /// Generates a key and asks the signer for a certificate to it.
    async fn request(
        &self,
        pod: &Pod,
        source: &PodCertificateProjection,
    ) -> Result<Pending, PodCertificateError> {
        let namespace = pod.metadata.namespace.as_deref().unwrap_or_default();
        let spec = pod.spec.as_ref();
        let account = spec
            .and_then(|s| s.service_account_name.as_deref())
            .filter(|a| !a.is_empty())
            .unwrap_or("default");
        let node = spec
            .and_then(|s| s.node_name.as_deref())
            .unwrap_or_default();
        let account_uid = self
            .uid_of(&ResourceScope::namespaced(SERVICE_ACCOUNTS, namespace).object(account))
            .await
            .map_err(PodCertificateError::ServiceAccount)?;
        let node_uid = self
            .uid_of(&ResourceRef::cluster(NODES, node))
            .await
            .map_err(PodCertificateError::Node)?;

        let key_type = key_type(&source.key_type)?;
        // Generating an RSA key takes seconds on a small machine.
        let generated = tokio::task::spawn_blocking(move || csr::generate(key_type))
            .await
            .map_err(|e| PodCertificateError::KeyGeneration(e.to_string()))?
            .map_err(|e| PodCertificateError::KeyGeneration(e.to_string()))?;
        let mut key = Vec::new();
        pem::encode("PRIVATE KEY", &generated.pkcs8, &mut key);

        let body = json!({
            "apiVersion": "certificates.k8s.io/v1",
            "kind": "PodCertificateRequest",
            "metadata": {
                "namespace": namespace,
                "generateName": "req-",
                "ownerReferences": [{
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "name": pod.metadata.name,
                    "uid": pod.metadata.uid,
                }],
            },
            "spec": {
                "signerName": source.signer_name,
                "podName": pod.metadata.name,
                "podUID": pod.metadata.uid,
                "serviceAccountName": account,
                "serviceAccountUID": account_uid,
                "nodeName": node,
                "nodeUID": node_uid,
                "maxExpirationSeconds": source.max_expiration_seconds,
                "stubPKCS10Request": STANDARD.encode(&generated.request),
                "unverifiedUserAnnotations": source.user_annotations,
            },
        });
        let body = without_absent(body);
        let created = self
            .client
            .create(
                &ResourceScope::namespaced(POD_CERTIFICATE_REQUESTS, namespace),
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await
            .map_err(PodCertificateError::Create)?;
        let name = created.meta.name.to_string();
        let created_at = created
            .meta
            .creation_timestamp
            .map_or_else(|| self.clock.unix_seconds(), v8s_api::time::Time::unix);
        Ok(Pending {
            key,
            abandon_at: created_at + ASSUME_DELETED_SECONDS + self.jitter_seconds(&name),
            name,
        })
    }

    async fn outcome(
        &self,
        namespace: &str,
        pending: &Pending,
    ) -> Result<Outcome, PodCertificateError> {
        let target =
            ResourceScope::namespaced(POD_CERTIFICATE_REQUESTS, namespace).object(&*pending.name);
        let get = |status| PodCertificateError::Get {
            name: format!("{namespace}/{}", pending.name),
            status,
        };
        let object = match self.client.get(&target).await {
            Ok(object) => object,
            // A server that lags behind the one that took the request does not know it
            // yet either.
            Err(status)
                if status.is_not_found() && self.clock.unix_seconds() > pending.abandon_at =>
            {
                return Ok(Outcome::Gone);
            }
            Err(status) => return Err(get(status)),
        };
        let request: PodCertificateRequest = object
            .decode()
            .map_err(|e| get(Status::bad_request(format!("decoding: {e}"))))?;
        let status = request.status.unwrap_or_default();
        for condition in status.conditions.into_iter().flatten() {
            let (reason, message) = (condition.reason, condition.message);
            match condition.type_.as_str() {
                "Denied" => return Ok(Outcome::Denied { reason, message }),
                "Failed" => return Ok(Outcome::Failed { reason, message }),
                "Issued" => {
                    let begin_refresh_at = status
                        .begin_refresh_at
                        .map_or(i64::MAX, |t| t.0.as_second())
                        .saturating_add(self.jitter_seconds(&pending.name));
                    return Ok(Outcome::Issued {
                        chain: clean_chain(status.certificate_chain.as_deref().unwrap_or_default()),
                        begin_refresh_at,
                    });
                }
                _ => {}
            }
        }
        Ok(Outcome::Pending)
    }

    /// Asks about `pending` until it is answered or `patience` is over.
    async fn await_outcome(
        &self,
        namespace: &str,
        pending: &Pending,
        patience: Duration,
    ) -> Result<Outcome, PodCertificateError> {
        let deadline = tokio::time::Instant::now() + patience;
        let mut pause = POLL_MIN;
        loop {
            match self.outcome(namespace, pending).await {
                Ok(Outcome::Pending) => {}
                // Not found yet: the request was created a moment ago.
                Err(PodCertificateError::Get { status, .. }) if status.is_not_found() => {}
                answered => return answered,
            }
            if tokio::time::Instant::now() + pause > deadline {
                return Ok(Outcome::Pending);
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(POLL_MAX);
        }
    }

    async fn advance(
        &self,
        pod: &Pod,
        record: &mut Record,
    ) -> Result<Credentials, PodCertificateError> {
        let namespace = pod.metadata.namespace.as_deref().unwrap_or_default();
        loop {
            let now = self.clock.unix_seconds();
            match std::mem::replace(&mut record.state, State::Initial) {
                State::Initial => {
                    record.state = State::Wait(self.request(pod, &record.source).await?);
                }
                State::Wait(pending) => {
                    let outcome = self
                        .await_outcome(namespace, &pending, FIRST_ISSUANCE_WAIT)
                        .await;
                    match outcome {
                        Ok(Outcome::Issued {
                            chain,
                            begin_refresh_at,
                        }) => {
                            record.state = State::Fresh(Issued {
                                key: pending.key,
                                chain,
                                begin_refresh_at,
                            });
                        }
                        Ok(Outcome::Denied { reason, message }) => {
                            record.state = State::Denied { reason, message };
                        }
                        Ok(Outcome::Failed { reason, message }) => {
                            record.state = State::Failed { reason, message };
                        }
                        Ok(Outcome::Gone) => {
                            return Err(PodCertificateError::Deleted(pending.name));
                        }
                        Ok(Outcome::Pending) => {
                            record.state = State::Wait(pending);
                            return Err(PodCertificateError::NotIssuedYet);
                        }
                        Err(error) => {
                            record.state = State::Wait(pending);
                            return Err(error);
                        }
                    }
                }
                State::Denied { reason, message } => {
                    record.state = State::Denied {
                        reason: reason.clone(),
                        message: message.clone(),
                    };
                    return Err(PodCertificateError::Denied { reason, message });
                }
                State::Failed { reason, message } => {
                    record.state = State::Failed {
                        reason: reason.clone(),
                        message: message.clone(),
                    };
                    return Err(PodCertificateError::Failed { reason, message });
                }
                State::Fresh(issued) => {
                    let mut credentials = Credentials {
                        key: issued.key.clone(),
                        chain: issued.chain.clone(),
                        refresh_in: issued.begin_refresh_at.saturating_sub(now).max(1),
                    };
                    if now < issued.begin_refresh_at {
                        record.state = State::Fresh(issued);
                        return Ok(credentials);
                    }
                    credentials.refresh_in = REFRESH_POLL_SECONDS;
                    match self.request(pod, &record.source).await {
                        Ok(pending) => record.state = State::WaitRefresh(issued, pending),
                        Err(error) => {
                            tracing::warn!(%error, "refreshing a pod certificate failed");
                            record.state = State::Fresh(issued);
                        }
                    }
                    return Ok(credentials);
                }
                State::WaitRefresh(issued, pending) => {
                    match self.outcome(namespace, &pending).await {
                        Ok(Outcome::Issued {
                            chain,
                            begin_refresh_at,
                        }) => {
                            record.state = State::Fresh(Issued {
                                key: pending.key,
                                chain,
                                begin_refresh_at,
                            });
                        }
                        Ok(Outcome::Denied { reason, message }) => {
                            record.state = State::Denied { reason, message };
                        }
                        Ok(Outcome::Failed { reason, message }) => {
                            record.state = State::Failed { reason, message };
                        }
                        // Ask again with a new key.
                        Ok(Outcome::Gone) => record.state = State::Fresh(issued),
                        Ok(Outcome::Pending) | Err(_) => {
                            let credentials = Credentials {
                                key: issued.key.clone(),
                                chain: issued.chain.clone(),
                                refresh_in: REFRESH_POLL_SECONDS,
                            };
                            record.state = State::WaitRefresh(issued, pending);
                            return Ok(credentials);
                        }
                    }
                }
            }
        }
    }

    /// The credentials of the projection at index `source` of the pod's projected
    /// volume `volume`. The first call for a projection requests its certificate and
    /// waits a short while for it; calls after `refresh_in` keep it current.
    pub(crate) async fn credentials(
        &self,
        pod: &Pod,
        volume: &str,
        source: usize,
        projection: &PodCertificateProjection,
    ) -> Result<Credentials, PodCertificateError> {
        let key = Key {
            pod_uid: pod.metadata.uid.clone().unwrap_or_default(),
            volume: volume.to_owned(),
            source,
        };
        // Only the pod's worker asks for its projections, one call at a time.
        let taken = self
            .records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key);
        let mut record = match taken {
            Some(record) if &record.source == projection => record,
            _ => Record {
                source: projection.clone(),
                state: State::Initial,
            },
        };
        let credentials = self.advance(pod, &mut record).await;
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, record);
        credentials
    }
}

#[cfg(test)]
mod tests;
