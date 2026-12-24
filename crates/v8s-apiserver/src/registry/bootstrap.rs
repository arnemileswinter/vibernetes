//! Objects every cluster has from the start. Reconciled at each start; creation is
//! idempotent, so several servers may run it at once.

use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::status::Status;

use super::{Registry, UserInfo, WriteOptions};

const NAMESPACES: [&str; 4] = ["default", "kube-system", "kube-public", "kube-node-lease"];

#[derive(Debug, thiserror::Error)]
#[error("bootstrap of {what}: {status}")]
pub struct BootstrapError {
    what: String,
    status: Status,
}

impl Registry {
    /// Creates what is missing of the default namespaces.
    ///
    /// # Errors
    /// When an object cannot be written.
    pub async fn bootstrap(&self) -> Result<(), BootstrapError> {
        let user = UserInfo::system("system:apiserver");
        let namespaces =
            ResourceScope::all(GroupVersionResource::from_static("", "v1", "namespaces"));
        for name in NAMESPACES {
            let body = format!(r#"{{"metadata":{{"name":"{name}"}}}}"#);
            self.ensure(&user, &namespaces, body.as_bytes())
                .await
                .map_err(|status| BootstrapError {
                    what: format!("namespace {name}"),
                    status,
                })?;
        }
        Ok(())
    }

    async fn ensure(
        &self,
        user: &UserInfo,
        scope: &ResourceScope,
        body: &[u8],
    ) -> Result<(), Status> {
        match self
            .create(user, scope, body, &WriteOptions::default())
            .await
        {
            Ok(_) => Ok(()),
            Err(status) if status.is_already_exists() => Ok(()),
            Err(status) => Err(status),
        }
    }
}
