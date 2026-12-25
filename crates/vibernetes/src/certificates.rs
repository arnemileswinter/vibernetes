//! The cluster's authority as the certificate controllers see it: they decide, it signs.

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use k8s_openapi::jiff::Timestamp;
use v8s_api::client::BoxFuture;
use v8s_apiserver::pki::{LEAF_LIFETIME, Pki, certificate_expiry, inspect_request};
use v8s_apiserver::registry::Registry;
use v8s_apiserver::registry::node_identity as record;
use v8s_controllers::certificates::{
    Config, KeyRequest, KeyRole, NodeIdentities, Refusal, Request, Verdict,
};

struct ClusterPki(Arc<Pki>);

impl v8s_controllers::certificates::Pki for ClusterPki {
    fn inspect(&self, request: &[u8]) -> Result<Request, String> {
        let request = inspect_request(request).map_err(|e| e.to_string())?;
        let key_pin = request.pin().to_vec();
        Ok(Request {
            key_pin,
            common_name: request.common_name.unwrap_or_default(),
            organizations: request.organizations,
            dns_names: request.dns_names,
            ip_addresses: request.ip_addresses,
            email_addresses: request.email_addresses,
            uris: request.uris,
        })
    }

    /// Every built-in signer is one of the cluster's two authorities: which, the usages
    /// say.
    fn sign(
        &self,
        _signer_name: &str,
        request: &[u8],
        usages: &[String],
        ttl: Duration,
        now: Timestamp,
    ) -> Result<Vec<u8>, String> {
        let now = u64::try_from(now.as_second()).map_err(|e| e.to_string())?;
        self.0
            .sign_request(request, usages, ttl, UNIX_EPOCH + Duration::from_secs(now))
            .map(String::into_bytes)
            .map_err(|e| e.to_string())
    }

    fn expiry(&self, certificate: &[u8]) -> Option<Timestamp> {
        let expiry = certificate_expiry(certificate)?
            .duration_since(UNIX_EPOCH)
            .ok()?;
        Timestamp::from_second(i64::try_from(expiry.as_secs()).ok()?).ok()
    }
}

/// The record of node names in the registry.
struct Recorded(Registry);

fn recorded<'a>(request: &KeyRequest<'a>) -> record::KeyRequest<'a> {
    record::KeyRequest {
        node: request.node,
        role: match request.role {
            KeyRole::Client => record::KeyRole::Client,
            KeyRole::Network => record::KeyRole::Network,
            KeyRole::Serving => record::KeyRole::Serving,
        },
        pin: request.key_pin,
        by_node: request.by_node,
        asked: request.asked,
        named: request.named,
        dns_names: request.dns_names,
        ip_addresses: request.ip_addresses,
    }
}

fn verdict(verdict: record::Verdict) -> Verdict {
    match verdict {
        record::Verdict::Unknown => Verdict::Unknown,
        record::Verdict::Fits => Verdict::Fits,
        record::Verdict::Refused(record::Refusal { reason, message }) => {
            Verdict::Refused(Refusal { reason, message })
        }
    }
}

impl NodeIdentities for Recorded {
    fn check(&self, request: &KeyRequest<'_>) -> Result<Verdict, String> {
        let found = self.0.node_identities().check(&recorded(request));
        found.map(verdict).map_err(|e| e.to_string())
    }

    fn bind<'a>(
        &'a self,
        request: &'a KeyRequest<'a>,
        until: i64,
    ) -> BoxFuture<'a, Result<Verdict, String>> {
        Box::pin(async move {
            let request = recorded(request);
            let bound = self.0.node_identities().bind(&request, until).await;
            bound.map(verdict).map_err(|status| status.to_string())
        })
    }

    fn serves_under(&self, node: &str) -> Result<Vec<String>, String> {
        let names = self.0.node_identities().serves_under(node);
        names.map_err(|e| e.to_string())
    }

    fn server_names(&self) -> Result<Vec<String>, String> {
        let names = self.0.node_identities().server_names();
        names.map_err(|e| e.to_string())
    }
}

/// What the certificate controllers of this server work with. `api_server_names` are
/// names no node gets a serving certificate for.
pub fn config(pki: Arc<Pki>, registry: Registry, api_server_names: Vec<String>) -> Config {
    Config {
        pki: Arc::new(ClusterPki(pki)),
        nodes: Arc::new(Recorded(registry)),
        longest_lifetime: LEAF_LIFETIME,
        api_server_names,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_approver_reads_what_the_authenticator_says_of_a_token() {
        assert_eq!(
            v8s_apiserver::authn::NODE_NAMES_EXTRA,
            v8s_controllers::certificates::NODE_NAMES_EXTRA
        );
    }
}
