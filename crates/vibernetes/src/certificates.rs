//! The cluster's authority as the certificate controllers see it: they decide, it signs.

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use k8s_openapi::jiff::Timestamp;
use v8s_apiserver::pki::{LEAF_LIFETIME, Pki, certificate_expiry, inspect_request};
use v8s_controllers::certificates::{Config, Request};

struct ClusterPki(Arc<Pki>);

impl v8s_controllers::certificates::Pki for ClusterPki {
    fn inspect(&self, request: &[u8]) -> Result<Request, String> {
        let request = inspect_request(request).map_err(|e| e.to_string())?;
        Ok(Request {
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

/// What the certificate controllers of this server work with. `api_server_names` are
/// names no node gets a serving certificate for.
pub fn config(pki: Arc<Pki>, api_server_names: Vec<String>) -> Config {
    Config {
        pki: Arc::new(ClusterPki(pki)),
        longest_lifetime: LEAF_LIFETIME,
        api_server_names,
    }
}
