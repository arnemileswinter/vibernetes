//! Claims a token does not hold itself but names a source for (OpenID Connect Core 1.0,
//! section 5.6.2): fetched from that source as a token of its own, and verified as one.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde::Deserialize;
use serde_json::Value;
use v8s_crypto::cert::TrustBundle;
use v8s_crypto::mac::Fingerprints;
use v8s_crypto::random::RandomError;

use super::provider::{Provider, get, is_signed};
use super::token::{Candidate, Claims, Requirements};
use crate::egress::Outside;
use crate::expiring::Expiring;
use crate::remote::{Bearer, bearer};

const MAX_ISSUERS: usize = 32;
const MAX_CACHED_CLAIMS: usize = 1024;
/// Bytes of a claim; a longer one is not kept.
const MAX_CACHED_BYTES: usize = 16 * 1024;
/// How long a claim holds before its source is asked again.
const CACHE_TTL: Duration = Duration::from_secs(10);
/// How long the keys of an issuer hold that only a claim named, so that one it withdrew
/// stops being good.
const ISSUER_TTL: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 * 60 });

/// An entry of `_claim_sources`.
#[derive(Clone, Default, Deserialize)]
#[serde(default)]
pub(super) struct Source {
    #[serde(rename = "endpoint")]
    url: String,
    access_token: String,
}

impl Source {
    /// What tells this source from another within one decision.
    pub fn question(&self) -> String {
        format!("groups {} {}", self.url, self.access_token)
    }
}

/// Where the claim is to be had, for a token that has it neither itself nor from
/// nowhere. A claim whose source is not an endpoint counts as absent.
pub(super) fn source(claims: &Claims, claim: &str) -> Result<Option<Source>, String> {
    if claims.contains_key(claim) {
        return Ok(None);
    }
    let Some(names) = claims.get("_claim_names") else {
        return Ok(None);
    };
    let names: HashMap<String, String> = Deserialize::deserialize(names)
        .map_err(|_| "error parsing distributed claim names".to_owned())?;
    let sources = claims
        .get("_claim_sources")
        .ok_or_else(|| "no claim sources".to_owned())?;
    let mut sources: HashMap<String, Source> = Deserialize::deserialize(sources)
        .map_err(|_| "could not parse claim sources".to_owned())?;
    let Some(name) = names.get(claim) else {
        return Ok(None);
    };
    let source = sources.remove(name).ok_or_else(|| {
        format!("id token _claim_names contained a source {name} missing in _claims_sources")
    })?;
    Ok((!source.url.is_empty()).then_some(source))
}

pub(super) struct Resolver {
    trust: TrustBundle,
    requirements: Requirements,
    outside: Arc<Outside>,
    /// The issuers of claims met lately.
    issuers: Expiring<String, Arc<Provider>>,
    fingerprints: Fingerprints,
    resolved: Expiring<[u8; 32], Value>,
}

impl Resolver {
    /// Claims may only be had from `outside`.
    pub fn new(
        trust: TrustBundle,
        requirements: Requirements,
        outside: Outside,
    ) -> Result<Self, RandomError> {
        Ok(Self {
            trust,
            requirements,
            outside: Arc::new(outside),
            issuers: Expiring::new(MAX_ISSUERS),
            fingerprints: Fingerprints::new()?,
            resolved: Expiring::new(MAX_CACHED_CLAIMS),
        })
    }

    async fn issuer(&self, name: &str) -> Result<Arc<Provider>, String> {
        if let Some(known) = self.issuers.get(name) {
            return Ok(known);
        }
        let outside = Some(Arc::clone(&self.outside));
        let provider = Provider::new(name, None, self.trust.clone(), outside);
        provider.initialize().await.map_err(|error| {
            tracing::warn!(issuer = name, %error, "the issuer of a claim cannot be discovered");
            "its issuer cannot be discovered".to_owned()
        })?;
        let provider = Arc::new(provider);
        self.issuers
            .put(name.to_owned(), Arc::clone(&provider), ISSUER_TTL);
        Ok(provider)
    }

    /// The value of `claim` from its source, which a verified token named.
    pub async fn resolve(&self, claim: &str, source: Source) -> Result<Value, String> {
        let key = self.fingerprints.of(&[
            claim.as_bytes(),
            source.url.as_bytes(),
            source.access_token.as_bytes(),
        ]);
        if let Some(value) = self.resolved.get(&key) {
            return Ok(value);
        }
        let failed = |e: String| format!("while getting distributed claim {claim:?}: {e}");
        let caller = match source.access_token.as_str() {
            "" => None,
            token => Some(Bearer::Token(
                bearer(token).map_err(|e| failed(format!("the access token {e}")))?,
            )),
        };
        let outside = Some(Arc::clone(&self.outside));
        let response = get(&source.url, &self.trust, caller, outside)
            .await
            .map_err(failed)?;
        let token = std::str::from_utf8(&response)
            .ok()
            .map(str::trim)
            .and_then(Candidate::parse)
            .ok_or_else(|| failed("the source did not return a token".to_owned()))?;
        let issuer = token
            .issuer()
            .ok_or_else(|| failed("the token of the source names no issuer".to_owned()))?;
        let algorithm = self
            .requirements
            .check(&token, SystemTime::now())
            .map_err(failed)?;
        let provider = self.issuer(issuer).await.map_err(failed)?;
        let (generation, keys) = provider
            .keys()
            .ok_or_else(|| failed("the issuer has no keys".to_owned()))?;
        if !is_signed(&token.token, algorithm, &keys) {
            let keys = provider.newer(generation).await.map_err(failed)?;
            if !is_signed(&token.token, algorithm, &keys) {
                return Err(failed("failed to verify id token signature".to_owned()));
            }
        }
        let mut claims = token.claims;
        let value = claims
            .remove(claim)
            .ok_or_else(|| failed("the token of the source does not hold the claim".to_owned()))?;
        if value.to_string().len() <= MAX_CACHED_BYTES {
            self.resolved.put(key, value.clone(), CACHE_TTL);
        }
        Ok(value)
    }
}
