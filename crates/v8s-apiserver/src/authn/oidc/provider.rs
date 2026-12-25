//! A token issuer: where it publishes its keys, and the keys it published last.

use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use serde_json::Value;
use tokio::time::Instant;
use v8s_crypto::alg::TokenAlgorithm;
use v8s_crypto::cert::TrustBundle;
use v8s_crypto::issuer_key::IssuerKey;

use super::super::jwt::Unverified;
use crate::remote::{Bearer, Remote};

const TIMEOUT: Duration = Duration::from_secs(30);
const MAX_KEYS: usize = 256;

/// Keys are fetched for a token no known key verifies: this often at once, and once more
/// every so long.
const FETCH_BURST: u32 = 3;
const FETCH_INTERVAL: Duration = Duration::from_secs(10);

const WELL_KNOWN: &str = "/.well-known/openid-configuration";

/// The GET of a URL an issuer named, trusting `trust`.
pub(super) async fn get(
    url: &str,
    trust: &TrustBundle,
    bearer: Option<Bearer>,
) -> Result<bytes::Bytes, String> {
    let tls = v8s_crypto::tls::client_config(trust, None).map_err(|e| e.to_string())?;
    let remote = Remote::new(url, tls, None)?.with_bearer(bearer);
    remote.get(TIMEOUT).await.map_err(|e| e.to_string())
}

#[derive(Default)]
struct Keys {
    known: Arc<[IssuerKey]>,
    /// Where they are published; known once the issuer has been discovered.
    url: Option<String>,
    /// Counts the fetches.
    generation: u64,
}

/// How many fetches may still be made, and since when that is known.
struct Allowance {
    left: u32,
    since: Instant,
}

pub(super) struct Provider {
    issuer: String,
    discovery_url: String,
    trust: TrustBundle,
    keys: RwLock<Keys>,
    allowance: Mutex<Allowance>,
    /// Held while keys are fetched.
    fetching: tokio::sync::Mutex<()>,
}

impl Provider {
    pub fn new(issuer: &str, discovery_url: Option<&str>, trust: TrustBundle) -> Self {
        let discovery_url = discovery_url.map_or_else(
            || format!("{}{WELL_KNOWN}", issuer.trim_end_matches('/')),
            str::to_owned,
        );
        Self {
            issuer: issuer.to_owned(),
            discovery_url,
            trust,
            keys: RwLock::new(Keys::default()),
            allowance: Mutex::new(Allowance {
                left: FETCH_BURST,
                since: Instant::now(),
            }),
            fetching: tokio::sync::Mutex::new(()),
        }
    }

    /// The keys and the generation they are of, once the issuer has published any.
    pub fn keys(&self) -> Option<(u64, Arc<[IssuerKey]>)> {
        let keys = self.keys.read().unwrap_or_else(PoisonError::into_inner);
        (keys.generation > 0).then(|| (keys.generation, Arc::clone(&keys.known)))
    }

    /// Finds out where the issuer publishes its keys and fetches them.
    pub async fn initialize(&self) -> Result<(), String> {
        let document = get(&self.discovery_url, &self.trust, None).await?;
        let document: Value = serde_json::from_slice(&document)
            .map_err(|_| "the discovery document is not JSON".to_owned())?;
        let member = |name: &str| document.get(name).and_then(Value::as_str);
        if member("issuer") != Some(self.issuer.as_str()) {
            return Err(format!(
                "oidc: issuer did not match the issuer returned by provider, expected {:?} got \
                 {:?}",
                self.issuer,
                member("issuer").unwrap_or_default()
            ));
        }
        let url = member("jwks_uri")
            .filter(|url| !url.is_empty())
            .ok_or_else(|| "the discovery document names no jwks_uri".to_owned())?;
        self.keys
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .url = Some(url.to_owned());
        self.fetch().await.map(|_| ())
    }

    /// Replaces the keys by those published now. A key that is gone is no longer good.
    pub async fn fetch(&self) -> Result<Arc<[IssuerKey]>, String> {
        let _fetching = self.fetching.lock().await;
        self.fetch_now().await
    }

    async fn fetch_now(&self) -> Result<Arc<[IssuerKey]>, String> {
        let url = self
            .keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .url
            .clone()
            .ok_or_else(|| "authenticator not initialized".to_owned())?;
        let document = get(&url, &self.trust, None).await?;
        let document: Value =
            serde_json::from_slice(&document).map_err(|_| "the keys are not JSON".to_owned())?;
        let published = document
            .get("keys")
            .and_then(Value::as_array)
            .ok_or_else(|| "the document holds no keys".to_owned())?;
        // Keys of other kinds or for other purposes stand next to those for tokens.
        let known: Arc<[IssuerKey]> = published
            .iter()
            .filter_map(|key| IssuerKey::from_jwk(|name| key.get(name).and_then(Value::as_str)))
            .take(MAX_KEYS)
            .collect();
        let mut keys = self.keys.write().unwrap_or_else(PoisonError::into_inner);
        keys.known = Arc::clone(&known);
        keys.generation += 1;
        Ok(known)
    }

    /// Keys newer than those of `generation`. Whoever sends tokens can cause this, so it
    /// is fetched at most as often as the allowance has it; a fetch that failed does not
    /// count.
    pub async fn newer(&self, generation: u64) -> Result<Arc<[IssuerKey]>, String> {
        let _fetching = self.fetching.lock().await;
        if let Some((current, known)) = self.keys()
            && current > generation
        {
            return Ok(known);
        }
        if !self.may_fetch() {
            return Err("the keys of the issuer were fetched too often".to_owned());
        }
        let known = self.fetch_now().await?;
        let mut allowance = self
            .allowance
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        allowance.left = allowance.left.saturating_sub(1);
        Ok(known)
    }

    fn may_fetch(&self) -> bool {
        let mut allowance = self
            .allowance
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        while allowance.left < FETCH_BURST && now - allowance.since >= FETCH_INTERVAL {
            allowance.left += 1;
            allowance.since += FETCH_INTERVAL;
        }
        if allowance.left == FETCH_BURST {
            allowance.since = now;
        }
        allowance.left > 0
    }
}

/// Whether one of `keys` signed the token with `algorithm`. A token that names its key
/// is only checked against that one.
pub(super) fn is_signed(
    token: &Unverified<'_>,
    algorithm: TokenAlgorithm,
    keys: &[IssuerKey],
) -> bool {
    let named = token.header.kid.as_deref().filter(|kid| !kid.is_empty());
    keys.iter()
        .filter(|key| named.is_none() || key.id() == named)
        .any(|key| key.verify(algorithm, token.signed, &token.signature))
}
