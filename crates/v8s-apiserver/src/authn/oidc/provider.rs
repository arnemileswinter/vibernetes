//! A token issuer: where it publishes its keys, and the keys it published last.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;

use serde_json::Value;
use tokio::sync::{OnceCell, Semaphore};
use tokio::time::Instant;
use v8s_crypto::alg::TokenAlgorithm;
use v8s_crypto::cert::TrustBundle;
use v8s_crypto::issuer_key::IssuerKey;

use super::super::jwt::Unverified;
use crate::egress::Outside;
use crate::remote::{Bearer, Remote};

const TIMEOUT: Duration = Duration::from_secs(30);
/// Between attempts to discover an issuer.
const RETRY_INTERVAL: Duration = Duration::from_millis(if cfg!(test) { 50 } else { 10_000 });
/// How often keys are fetched without a token asking for it, so that one an issuer
/// withdrew stops being good.
const REFRESH_INTERVAL: Duration = Duration::from_secs(10 * 60);
const MAX_KEYS: usize = 256;

/// Keys are fetched for a token no known key verifies: this often at once, and once more
/// every so long.
const FETCH_BURST: u32 = 3;
const FETCH_INTERVAL: Duration = Duration::from_secs(10);
/// How long a failed fetch is the answer to who asks for newer keys.
const FAILURE_PAUSE: Duration = Duration::from_secs(10);
/// Requests that may wait for the keys of one issuer.
const MAX_WAITING: usize = 64;

const WELL_KNOWN: &str = "/.well-known/openid-configuration";

/// The GET of a URL an issuer named, trusting `trust`. Why it failed is only logged: the
/// error can reach whoever sent the token, and says nothing about the network here.
pub(super) async fn get(
    url: &str,
    trust: &TrustBundle,
    bearer: Option<Bearer>,
    outside: Option<Arc<Outside>>,
) -> Result<bytes::Bytes, String> {
    let tls = v8s_crypto::tls::client_config(trust, None).map_err(|e| e.to_string())?;
    let remote = Remote::new(url, tls, None)?
        .with_bearer(bearer)
        .confined_to(outside);
    remote.get(TIMEOUT).await.map_err(|error| {
        let url = url.split('?').next();
        tracing::warn!(url, %error, "a document of a token issuer cannot be fetched");
        "there was no usable response".to_owned()
    })
}

#[derive(Default)]
struct Keys {
    known: Arc<[IssuerKey]>,
    /// Where they are published; known once the issuer has been discovered.
    url: Option<String>,
    /// Counts the fetches.
    generation: u64,
}

type Fetched = Result<Arc<[IssuerKey]>, String>;

/// What is kept about the fetches that tokens cause.
struct Fetches {
    /// How many may still be made, and since when that is known.
    left: u32,
    since: Instant,
    /// The one under way, whose outcome is that of all who wait for it.
    round: Option<Arc<OnceCell<Fetched>>>,
    /// Why the last fetch failed, and until when that is the answer.
    failed: Option<(Instant, String)>,
}

pub(super) struct Provider {
    issuer: String,
    discovery_url: String,
    trust: TrustBundle,
    /// Set for an issuer the configuration does not name.
    outside: Option<Arc<Outside>>,
    keys: RwLock<Keys>,
    fetches: Mutex<Fetches>,
    /// Held while keys are fetched.
    fetching: tokio::sync::Mutex<()>,
    waiting: Semaphore,
}

impl Provider {
    pub fn new(
        issuer: &str,
        discovery_url: Option<&str>,
        trust: TrustBundle,
        outside: Option<Arc<Outside>>,
    ) -> Self {
        let discovery_url = discovery_url.map_or_else(
            || format!("{}{WELL_KNOWN}", issuer.trim_end_matches('/')),
            str::to_owned,
        );
        Self {
            issuer: issuer.to_owned(),
            discovery_url,
            trust,
            outside,
            keys: RwLock::new(Keys::default()),
            fetches: Mutex::new(Fetches {
                left: FETCH_BURST,
                since: Instant::now(),
                round: None,
                failed: None,
            }),
            fetching: tokio::sync::Mutex::new(()),
            waiting: Semaphore::new(MAX_WAITING),
        }
    }

    /// Whether `other` is the same issuer, reached in the same way.
    pub fn is_same(&self, other: &Self) -> bool {
        self.issuer == other.issuer
            && self.discovery_url == other.discovery_url
            && self.trust == other.trust
    }

    /// Takes over the keys `other` has, for the time until the issuer is discovered.
    pub fn begin_with_keys_of(&self, other: &Self) {
        if let Some((generation, known)) = other.keys() {
            let mut keys = self.keys.write().unwrap_or_else(PoisonError::into_inner);
            keys.generation = generation;
            keys.known = known;
        }
    }

    /// Discovers the issuer, however often that takes, and then keeps its keys current.
    pub async fn follow(self: Arc<Self>) {
        let issuer = self.issuer.as_str();
        while let Err(error) = self.initialize().await {
            tracing::error!(issuer, %error, "a token issuer cannot be discovered");
            tokio::time::sleep(RETRY_INTERVAL).await;
        }
        loop {
            tokio::time::sleep(REFRESH_INTERVAL).await;
            if let Err(error) = self.fetch().await {
                tracing::warn!(issuer, %error, "the keys of a token issuer cannot be fetched");
            }
        }
    }

    /// The keys and the generation they are of, once the issuer has published any.
    pub fn keys(&self) -> Option<(u64, Arc<[IssuerKey]>)> {
        let keys = self.keys.read().unwrap_or_else(PoisonError::into_inner);
        (keys.generation > 0).then(|| (keys.generation, Arc::clone(&keys.known)))
    }

    async fn get(&self, url: &str) -> Result<bytes::Bytes, String> {
        get(url, &self.trust, None, self.outside.clone()).await
    }

    /// Finds out where the issuer publishes its keys and fetches them.
    pub async fn initialize(&self) -> Result<(), String> {
        let document = self.get(&self.discovery_url).await?;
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
    pub async fn fetch(&self) -> Fetched {
        let _fetching = self.fetching.lock().await;
        let fetched = self.fetch_now().await;
        let failure = fetched.as_ref().err();
        self.fetches().failed = failure.map(|e| (Instant::now() + FAILURE_PAUSE, e.clone()));
        fetched
    }

    async fn fetch_now(&self) -> Fetched {
        let url = self
            .keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .url
            .clone()
            .ok_or_else(|| "authenticator not initialized".to_owned())?;
        let document = self.get(&url).await?;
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

    fn fetches(&self) -> MutexGuard<'_, Fetches> {
        self.fetches.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keys newer than those of `generation`. Whoever sends tokens can cause this, so
    /// what comes of it is bounded: all who ask at the same time get the outcome of one
    /// fetch, one that failed is the answer for a while, and there are only so many
    /// fetches and so many who wait.
    pub async fn newer(&self, generation: u64) -> Fetched {
        if let Some((current, known)) = self.keys()
            && current > generation
        {
            return Ok(known);
        }
        let _waiting = self
            .waiting
            .try_acquire()
            .map_err(|_| "too many requests wait for the keys of the issuer".to_owned())?;
        let round = {
            let mut fetches = self.fetches();
            if let Some((until, error)) = &fetches.failed
                && Instant::now() < *until
            {
                return Err(error.clone());
            }
            Arc::clone(fetches.round.get_or_insert_default())
        };
        round.get_or_init(|| self.next_round()).await.clone()
    }

    async fn next_round(&self) -> Fetched {
        // Counted before it is made: whoever asked for it may be gone before it ends.
        let fetched = if self.may_fetch() {
            self.fetch().await
        } else {
            Err("the keys of the issuer were fetched too often".to_owned())
        };
        self.fetches().round = None;
        fetched
    }

    /// Whether another fetch may be made now, which then counts as made.
    fn may_fetch(&self) -> bool {
        let mut fetches = self.fetches();
        let now = Instant::now();
        while fetches.left < FETCH_BURST && now - fetches.since >= FETCH_INTERVAL {
            fetches.left += 1;
            fetches.since += FETCH_INTERVAL;
        }
        if fetches.left == FETCH_BURST {
            fetches.since = now;
        }
        let may = fetches.left > 0;
        fetches.left = fetches.left.saturating_sub(1);
        may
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_so_many_wait() {
        let trust = TrustBundle::new([]).unwrap();
        let provider = Provider::new("https://issuer.example", None, trust, None);
        let all = provider.waiting.acquire_many(64).await.unwrap();
        let refusal = provider.newer(0).await.unwrap_err();
        assert!(refusal.contains("too many requests wait"), "{refusal}");
        drop(all);
        let refusal = provider.newer(0).await.unwrap_err();
        assert!(refusal.contains("not initialized"), "{refusal}");
    }
}
