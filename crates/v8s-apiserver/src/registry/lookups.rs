//! What authentication reads from stored objects: the objects tokens are bound to, and
//! bootstrap token Secrets.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use serde_json::Value;

use super::{Registry, stored_meta};
use crate::authn::ServiceAccountLookup;
use crate::authn::{BootstrapToken, BootstrapTokens, BoundKind, LiveObject, LookupError};

const BOOTSTRAP_NAMESPACE: &str = "kube-system";
const BOOTSTRAP_NAME_PREFIX: &str = "bootstrap-token-";
const BOOTSTRAP_TYPE: &str = "bootstrap.kubernetes.io/token";

impl Registry {
    /// The stored bytes of a core or grouped object, by resource name.
    pub(super) fn stored(
        &self,
        group: &str,
        resource: &str,
        namespace: &str,
        name: &str,
    ) -> Option<Bytes> {
        let info = self.catalog().served(group, resource)?;
        let namespace = (!namespace.is_empty()).then_some(namespace);
        self.store()
            .get(&info.key(namespace, name))
            .map(|value| value.bytes)
    }
}

impl ServiceAccountLookup for Registry {
    fn get(
        &self,
        kind: BoundKind,
        namespace: &str,
        name: &str,
    ) -> Result<Option<LiveObject>, LookupError> {
        let resource = match kind {
            BoundKind::ServiceAccount => "serviceaccounts",
            BoundKind::Pod => "pods",
            BoundKind::Secret => "secrets",
            BoundKind::Node => "nodes",
        };
        let Some(bytes) = self.stored("", resource, namespace, name) else {
            return Ok(None);
        };
        let meta = stored_meta(&bytes).map_err(|status| LookupError(status.message))?;
        Ok(Some(LiveObject {
            uid: meta.uid.into(),
            deletion_timestamp: meta.deletion_timestamp.map(v8s_api::time::Time::unix),
        }))
    }
}

impl BootstrapTokens for Registry {
    fn get(&self, token_id: &str) -> Result<Option<BootstrapToken>, LookupError> {
        let name = format!("{BOOTSTRAP_NAME_PREFIX}{token_id}");
        let Some(bytes) = self.stored("", "secrets", BOOTSTRAP_NAMESPACE, &name) else {
            return Ok(None);
        };
        let secret: Value = serde_json::from_slice(&bytes)
            .map_err(|e| LookupError(format!("stored Secret: {e}")))?;
        let deleting = secret
            .pointer("/metadata/deletionTimestamp")
            .is_some_and(|t| !t.is_null());
        if deleting || secret.get("type").and_then(Value::as_str) != Some(BOOTSTRAP_TYPE) {
            return Ok(None);
        }
        let field = |key: &str| -> Option<String> {
            let encoded = secret.get("data")?.get(key)?.as_str()?;
            String::from_utf8(STANDARD.decode(encoded).ok()?).ok()
        };
        Ok(Some(BootstrapToken {
            token_id: field("token-id").unwrap_or_default(),
            token_secret: field("token-secret").unwrap_or_default(),
            expiration: field("expiration"),
            usage_authentication: field("usage-bootstrap-authentication"),
            extra_groups: field("auth-extra-groups"),
        }))
    }
}
