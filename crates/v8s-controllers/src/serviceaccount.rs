//! Keeps a `default` ServiceAccount in every active namespace.

use std::sync::{Arc, Weak};

use bytes::Bytes;
use serde::Deserialize;
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, Object, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::status::Status;

use crate::framework::{Context, Error, Informer, Reconciler};

pub(crate) const NAMESPACES: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "namespaces");
pub(crate) const SERVICE_ACCOUNTS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "serviceaccounts");

const NAME: &str = "default";

/// The cause the NamespaceLifecycle admission plugin attaches when it refuses a create in a
/// terminating namespace.
const NAMESPACE_TERMINATING: &str = "NamespaceTerminating";

/// Whether a create failed only because the namespace is going away, which needs no retry.
pub(crate) fn namespace_is_terminating(status: &Status) -> bool {
    status.cause(NAMESPACE_TERMINATING).is_some()
}

/// Whether new content belongs in the namespace.
pub(crate) fn is_active(namespace: &Object) -> bool {
    #[derive(Deserialize)]
    struct Phase {
        #[serde(default)]
        status: Option<PhaseStatus>,
    }
    #[derive(Deserialize)]
    struct PhaseStatus {
        #[serde(default)]
        phase: Option<String>,
    }
    let phase = namespace
        .decode::<Phase>()
        .ok()
        .and_then(|n| n.status?.phase);
    match phase.as_deref() {
        Some("Active") => true,
        // A namespace the server has not given a phase is active until it is deleted.
        None | Some("") => !namespace.meta.is_deleting(),
        Some(_) => false,
    }
}

pub struct ServiceAccountController {
    client: Arc<dyn Client>,
    namespaces: Arc<Informer>,
    service_accounts: Arc<Informer>,
    /// Keys of namespaces.
    queue: WorkQueue<ObjectKey>,
}

impl ServiceAccountController {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("service-account-controller"),
            namespaces: ctx.informers.informer(&NAMESPACES),
            service_accounts: ctx.informers.informer(&SERVICE_ACCOUNTS),
            queue: WorkQueue::default(),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.namespaces.on_change(move |change| {
            if let Some(controller) = weak.upgrade()
                && let Change::Added { key, new } | Change::Updated { key, new, .. } = change
                && is_active(new)
            {
                controller.queue.add(key.clone());
            }
        });
        let weak = Arc::downgrade(&controller);
        controller.service_accounts.on_change(move |change| {
            if let Some(controller) = weak.upgrade()
                && let Change::Deleted { key, .. } = change
                && &*key.name == NAME
            {
                controller.queue.add(ObjectKey::new("", &key.namespace));
            }
        });
        controller
    }

    /// Ensures the account exists in the namespace called `name`.
    async fn ensure(&self, name: &str) -> Result<(), Status> {
        let Some(namespace) = self.namespaces.get("", name) else {
            return Ok(());
        };
        if !is_active(&namespace) || self.service_accounts.get(name, NAME).is_some() {
            return Ok(());
        }
        let body = serde_json::json!({
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": NAME, "namespace": name},
        });
        let scope = ResourceScope::namespaced(SERVICE_ACCOUNTS, name);
        match self
            .client
            .create(
                &scope,
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(status) if status.is_already_exists() || namespace_is_terminating(&status) => {
                Ok(())
            }
            Err(status) => Err(status),
        }
    }
}

impl Reconciler for ServiceAccountController {
    fn name(&self) -> &'static str {
        "serviceaccount-controller"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.namespaces]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async move { Ok(self.ensure(&key.name).await?) })
    }
}

#[cfg(test)]
pub(crate) mod tests;
