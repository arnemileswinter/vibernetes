//! What authentication reads from stored objects: the objects tokens are bound to, and
//! bootstrap token Secrets.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use serde_json::Value;

use v8s_api::ident::GroupResource;
use v8s_api::legacy_token::{INVALID_SINCE_LABEL, LAST_USED_LABEL};
use v8s_api::status::Status;

use super::{Catalog, Registry, stored_meta};
use crate::authn::{
    Binding, BootstrapToken, BootstrapTokens, BoundKind, LiveObject, LookupError, NODE_NAMES_KEY,
    ObjectRef, ServiceAccountLookup, TokenSecret, TokenSpec,
};

const BOOTSTRAP_NAMESPACE: &str = "kube-system";
const BOOTSTRAP_NAME_PREFIX: &str = "bootstrap-token-";
const BOOTSTRAP_TYPE: &str = "bootstrap.kubernetes.io/token";

impl Registry {
    /// What the store keys of all bootstrap token Secrets begin with.
    #[must_use]
    pub fn bootstrap_token_keys() -> Option<Bytes> {
        let secrets = Catalog::builtin().served("", "secrets")?;
        Some(secrets.key(Some(BOOTSTRAP_NAMESPACE), BOOTSTRAP_NAME_PREFIX))
    }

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

    /// A token of a service account for a token Secret: without expiry, accepted while
    /// the account and the Secret exist.
    ///
    /// # Errors
    /// 404 when the Secret is not there; 500 when the server has no signing key.
    pub fn secret_token(
        &self,
        namespace: &str,
        account: &str,
        account_uid: &str,
        secret: &str,
    ) -> Result<String, Status> {
        let tokens = self
            .tokens()
            .ok_or_else(|| Status::internal_error("the server does not issue tokens"))?;
        let stored = self
            .stored("", "secrets", namespace, secret)
            .ok_or_else(|| Status::not_found(&GroupResource::new("", "secrets"), secret))?;
        let reference = |name: &str, uid: &str| ObjectRef {
            name: name.to_owned(),
            uid: uid.to_owned(),
        };
        let spec = TokenSpec {
            namespace,
            service_account: &reference(account, account_uid),
            binding: &Binding::Secret(reference(secret, &stored_meta(&stored)?.uid)),
            audiences: &[],
            expiration_seconds: 0,
            warn_after_seconds: 0,
        };
        tokens
            .issuer
            .issue_unexpiring(&spec, std::time::SystemTime::now())
            .map_err(Status::internal_error)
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

    fn token_secret(
        &self,
        namespace: &str,
        name: &str,
        account: &str,
    ) -> Result<Option<TokenSecret>, LookupError> {
        let read = |resource: &str, name: &str| -> Result<Option<Value>, LookupError> {
            self.stored("", resource, namespace, name)
                .map(|bytes| serde_json::from_slice(&bytes))
                .transpose()
                .map_err(|e| LookupError(format!("stored {resource}: {e}")))
        };
        let Some(secret) = read("secrets", name)? else {
            return Ok(None);
        };
        let Some(account) = read("serviceaccounts", account)? else {
            return Ok(None);
        };
        let label = |key: &str| {
            let labels = secret.get("metadata").and_then(|meta| meta.get("labels"));
            labels
                .and_then(|labels| labels.get(key))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let token = secret.pointer("/data/token").and_then(Value::as_str);
        Ok(Some(TokenSecret {
            uid: secret
                .pointer("/metadata/uid")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            token: STANDARD
                .decode(token.unwrap_or_default())
                .map_err(|e| LookupError(format!("stored Secret: {e}")))?,
            invalid_since: label(INVALID_SINCE_LABEL),
            last_used: label(LAST_USED_LABEL),
            auto_generated: account
                .get("secrets")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .any(|reference| reference.get("name").and_then(Value::as_str) == Some(name)),
        }))
    }

    fn record_use(&self, namespace: &str, name: &str, uid: &str, day: &str) {
        self.record_token_use(namespace, name, uid, day);
    }

    fn is_withdrawn(&self, node: &str, issued: i64) -> Result<bool, LookupError> {
        self.node_identities().is_withdrawn(node, issued)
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
            // What is there and cannot be read is no licence for every node.
            node_names: secret
                .get("data")
                .and_then(|data| data.get(NODE_NAMES_KEY))
                .map(|_| field(NODE_NAMES_KEY).unwrap_or_default()),
        }))
    }
}
