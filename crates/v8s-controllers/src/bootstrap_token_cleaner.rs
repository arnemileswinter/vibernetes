//! Bootstrap token cleaner: deletes `bootstrap.kubernetes.io/token` Secrets in
//! `kube-system` once their `expiration` has passed. An expiration that cannot be read
//! counts as passed; a token without one stays.

use std::sync::{Arc, Weak};
use std::time::Duration;

use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::jiff::Timestamp;
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, DeleteOptions, Preconditions};
use v8s_api::ident::ResourceRef;

use crate::framework::resource::SECRETS;
use crate::framework::{Clock, Context, Error, Informer, Reconciler};

const NAMESPACE: &str = "kube-system";
const TOKEN_TYPE: &str = "bootstrap.kubernetes.io/token";

/// How long the token is still good for; `None` when it does not expire.
/// `Some(Duration::ZERO)` means it has.
fn remaining(secret: &Secret, now: Timestamp) -> Option<Duration> {
    let expiration = secret.data.as_ref()?.get("expiration")?;
    if expiration.0.is_empty() {
        return None;
    }
    let expires = std::str::from_utf8(&expiration.0)
        .ok()
        .and_then(|text| text.parse::<Timestamp>().ok());
    Some(match expires {
        Some(expires) => Duration::try_from(expires.duration_since(now)).unwrap_or(Duration::ZERO),
        None => Duration::ZERO,
    })
}

pub struct BootstrapTokenCleaner {
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    secrets: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
}

impl BootstrapTokenCleaner {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("token-cleaner"),
            clock: ctx.clock.clone(),
            secrets: ctx.informers.informer(&SECRETS),
            queue: WorkQueue::default(),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.secrets.on_change(move |change| {
            if let Some(controller) = weak.upgrade()
                && let Change::Added { key, .. } | Change::Updated { key, .. } = change
                && &*key.namespace == NAMESPACE
            {
                controller.queue.add(key.clone());
            }
        });
        controller
    }

    async fn sync_secret(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(cached) = self.secrets.get_key(key) else {
            return Ok(());
        };
        if &*key.namespace != NAMESPACE {
            return Ok(());
        }
        let secret: Secret = cached.decode()?;
        if secret.type_.as_deref() != Some(TOKEN_TYPE) {
            return Ok(());
        }
        match remaining(&secret, self.clock.now()) {
            None => {}
            Some(Duration::ZERO) => {
                let target = ResourceRef::namespaced(SECRETS.clone(), NAMESPACE, &*key.name);
                let options = DeleteOptions {
                    preconditions: Preconditions {
                        uid: Some(cached.meta.uid.to_string()),
                        resource_version: None,
                    },
                    ..DeleteOptions::default()
                };
                match self.client.delete(&target, &options).await {
                    Ok(_) => {}
                    Err(status) if status.is_not_found() || status.is_conflict() => {}
                    Err(status) => return Err(status.into()),
                }
            }
            Some(wait) => self.queue.add_after(key.clone(), wait),
        }
        Ok(())
    }
}

impl Reconciler for BootstrapTokenCleaner {
    fn name(&self) -> &'static str {
        "bootstrap-token-cleaner"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.secrets]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_secret(key))
    }
}

#[cfg(test)]
mod tests;
