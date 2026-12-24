//! Keeps a `default` ServiceAccount in every active namespace.

use std::sync::Arc;

use bytes::Bytes;
use serde::Deserialize;
use v8s_api::client::cache::{ObjectKey, Store};
use v8s_api::client::{Client, Object, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::status::Status;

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
    namespaces: Arc<Store<ObjectKey>>,
    service_accounts: Arc<Store<ObjectKey>>,
}

impl ServiceAccountController {
    #[must_use]
    pub fn new(
        client: Arc<dyn Client>,
        namespaces: Arc<Store<ObjectKey>>,
        service_accounts: Arc<Store<ObjectKey>>,
    ) -> Self {
        Self {
            client,
            namespaces,
            service_accounts,
        }
    }

    /// Ensures the account exists in the namespace called `name`.
    ///
    /// # Errors
    /// When the create fails for another reason than the account existing or the namespace
    /// terminating.
    pub async fn sync(&self, name: &str) -> Result<(), Status> {
        let Some(namespace) = self.namespaces.get(&ObjectKey::new("", name)) else {
            return Ok(());
        };
        if !is_active(&namespace)
            || self
                .service_accounts
                .get(&ObjectKey::new(name, NAME))
                .is_some()
        {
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

#[cfg(test)]
pub(crate) mod tests;
