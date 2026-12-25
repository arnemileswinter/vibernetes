//! Tokens of other issuers: OpenID Connect ID tokens and JSON Web Tokens like them.
//!
//! An issuer is discovered and its keys are fetched ahead of the tokens, in a task of its
//! own. A token waits for the network only when no known key verifies it, or when it
//! names a source for its groups instead of holding them.

mod claims;
mod configuration;
mod distributed;
mod provider;
mod token;

use std::path::Path;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

use http::Uri;
use serde_json::Value;
use tokio::task::JoinHandle;

use self::configuration::Issuer;
use self::distributed::Resolver;
use self::provider::{Provider, is_signed};
use self::token::{Candidate, Requirements};
use super::{AuthnError, TokenAuthenticator, UserInfo, jwt};
use crate::config_file::{ConfigError, Watched};
use crate::egress::Outside;
use crate::settle::Asker;

pub use self::configuration::OidcFlags;

/// Between attempts to discover an issuer.
const RETRY_INTERVAL: Duration = Duration::from_millis(if cfg!(test) { 50 } else { 10_000 });
/// How often keys are fetched without a token asking for it, so that one an issuer
/// withdrew stops being good.
const REFRESH_INTERVAL: Duration = Duration::from_secs(10 * 60);
/// How often it is looked whether the issuers of a new configuration are discovered.
const ADOPT_INTERVAL: Duration = Duration::from_millis(200);

fn refused(reason: &str) -> AuthnError {
    AuthnError::Refused(format!("oidc: {reason}"))
}

fn host(url: &str) -> Option<String> {
    let host = url.parse::<Uri>().ok()?.host()?.to_owned();
    Some(host.trim_matches(['[', ']']).to_owned())
}

/// Authenticates the tokens of one issuer.
struct JwtAuthenticator {
    issuer: String,
    requirements: Requirements,
    mapping: claims::Mapping,
    provider: Arc<Provider>,
    resolver: Arc<Resolver>,
    asker: Asker,
}

impl JwtAuthenticator {
    fn new(issuer: Issuer, outside: &Outside) -> Result<Self, ConfigError> {
        let Issuer {
            url,
            discovery_url,
            trust,
            requirements,
            mapping,
        } = issuer;
        let provider = Provider::new(&url, discovery_url.as_deref(), trust.clone(), None);
        // What the configuration names itself may be anywhere.
        let named = [Some(url.as_str()), discovery_url.as_deref()];
        let outside = outside
            .clone()
            .allowing(named.into_iter().flatten().filter_map(host));
        let resolver = Resolver::new(trust, requirements.clone(), outside).map_err(|e| {
            ConfigError::Setup {
                what: url.clone(),
                reason: e.to_string(),
            }
        })?;
        Ok(Self {
            issuer: url,
            requirements,
            mapping,
            provider: Arc::new(provider),
            resolver: Arc::new(resolver),
            asker: Asker::new(),
        })
    }

    /// Discovers the issuer, however often that takes, and then keeps its keys current.
    async fn follow(self: Arc<Self>) {
        let issuer = self.issuer.as_str();
        while let Err(error) = self.provider.initialize().await {
            tracing::error!(issuer, %error, "a token issuer cannot be discovered");
            tokio::time::sleep(RETRY_INTERVAL).await;
        }
        loop {
            tokio::time::sleep(REFRESH_INTERVAL).await;
            if let Err(error) = self.provider.fetch().await {
                tracing::warn!(issuer, %error, "the keys of a token issuer cannot be fetched");
            }
        }
    }

    fn check_signature(
        &self,
        candidate: &Candidate<'_>,
        now: SystemTime,
    ) -> Result<(), AuthnError> {
        let (generation, keys) = self
            .provider
            .keys()
            .ok_or_else(|| refused("authenticator not initialized"))?;
        let algorithm = self
            .requirements
            .check(candidate, now)
            .map_err(|e| refused(&format!("verify token: {e}")))?;
        if is_signed(&candidate.token, algorithm, &keys) {
            return Ok(());
        }
        let newer = self.asker.ask("keys", || {
            let provider = Arc::clone(&self.provider);
            async move { provider.newer(generation).await }
        });
        let keys = newer
            .ok_or(AuthnError::Undecided)?
            .map_err(|e| refused(&format!("verify token: fetching keys: {e}")))?;
        if is_signed(&candidate.token, algorithm, &keys) {
            Ok(())
        } else {
            Err(refused("verify token: failed to verify id token signature"))
        }
    }

    /// Puts the groups claim in place if the token only says where it is.
    fn expand(&self, claims: &mut token::Claims) -> Result<(), AuthnError> {
        let Some(claim) = self.mapping.groups_claim() else {
            return Ok(());
        };
        let failed = |e: String| refused(&format!("could not expand distributed claims: {e}"));
        let Some(source) = distributed::source(claims, claim).map_err(failed)? else {
            return Ok(());
        };
        let question = source.question();
        let value: Option<Result<Value, String>> = self.asker.ask(&question, || {
            let (resolver, claim) = (Arc::clone(&self.resolver), claim.to_owned());
            async move { resolver.resolve(&claim, source).await }
        });
        let value = value.ok_or(AuthnError::Undecided)?.map_err(failed)?;
        claims.insert(claim.to_owned(), value);
        Ok(())
    }

    fn authenticate(
        &self,
        mut candidate: Candidate<'_>,
        now: SystemTime,
    ) -> Result<UserInfo, AuthnError> {
        self.check_signature(&candidate, now)?;
        self.expand(&mut candidate.claims)?;
        self.mapping
            .user(&candidate.claims)
            .map_err(|e| refused(&e))
    }
}

/// An authenticator with the task that follows its issuer, which ends with it.
struct Followed {
    authenticator: Arc<JwtAuthenticator>,
    task: JoinHandle<()>,
}

impl Drop for Followed {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Followed {
    fn is_discovered(&self) -> bool {
        self.authenticator.provider.keys().is_some()
    }
}

type Set = Arc<[Arc<Followed>]>;

fn follow(issuers: Vec<Issuer>, outside: &Outside) -> Result<Set, ConfigError> {
    let authenticators = issuers
        .into_iter()
        .map(|issuer| JwtAuthenticator::new(issuer, outside).map(Arc::new))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(authenticators
        .into_iter()
        .map(|authenticator| {
            Arc::new(Followed {
                task: tokio::spawn(Arc::clone(&authenticator).follow()),
                authenticator,
            })
        })
        .collect())
}

/// `next`, with what `current` has for an issuer that is still to be discovered.
fn merged(next: &Set, current: &Set) -> Set {
    next.iter()
        .map(|new| {
            let issuer = &new.authenticator.issuer;
            current
                .iter()
                .find(|old| !new.is_discovered() && old.authenticator.issuer == *issuer)
                .unwrap_or(new)
        })
        .cloned()
        .collect()
}

/// Authenticates the tokens of every configured issuer.
pub struct JwtAuthenticators(RwLock<Set>);

impl JwtAuthenticators {
    /// The issuer of the `--oidc-*` flags, `None` when none was given. `own_issuer` is
    /// that of the server's own tokens. A token may name a source for its groups; `outside`
    /// says where one may be that is not at the issuer itself.
    ///
    /// # Errors
    /// When the flags describe no usable issuer.
    pub fn from_flags(
        flags: &OidcFlags,
        own_issuer: &str,
        outside: &Outside,
    ) -> Result<Option<Arc<Self>>, ConfigError> {
        let Some(issuer) = flags.issuer(&[own_issuer.to_owned()])? else {
            return Ok(None);
        };
        let set = follow(vec![issuer], outside)?;
        Ok(Some(Arc::new(Self(RwLock::new(set)))))
    }

    fn set(&self) -> Set {
        Arc::clone(&self.0.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Puts `next` in place, each issuer as soon as it is discovered; until then what was
    /// there for it stays. Issuers that are not in `next` are gone at once. Does not end.
    async fn adopt(&self, next: &Set) {
        loop {
            let merged = merged(next, &self.set());
            *self.0.write().unwrap_or_else(PoisonError::into_inner) = merged;
            if next.iter().all(|new| new.is_discovered()) {
                break;
            }
            tokio::time::sleep(ADOPT_INTERVAL).await;
        }
        tracing::info!("the authentication configuration is in use");
        std::future::pending().await
    }
}

impl TokenAuthenticator for JwtAuthenticators {
    fn authenticate_token(
        &self,
        token: &str,
        now: SystemTime,
    ) -> Result<Option<UserInfo>, AuthnError> {
        let set = self.set();
        if set.is_empty() {
            return Ok(None);
        }
        let Some(candidate) = Candidate::parse(token) else {
            return Ok(None);
        };
        let issued = set
            .iter()
            .find(|known| candidate.issuer() == Some(known.authenticator.issuer.as_str()));
        match issued {
            None => Ok(None),
            Some(known) => known.authenticator.authenticate(candidate, now).map(Some),
        }
    }

    fn is_meant(&self, token: &str) -> bool {
        let set = self.set();
        !set.is_empty()
            && jwt::unverified_issuer(token).is_some_and(|name| {
                set.iter()
                    .any(|known| known.authenticator.issuer == token::issuer(&name))
            })
    }
}

/// An `AuthenticationConfiguration` file in use.
pub struct AuthenticationConfig {
    file: Watched,
    disallowed: Vec<String>,
    outside: Outside,
    current: Arc<JwtAuthenticators>,
}

impl AuthenticationConfig {
    /// `own_issuer` and `outside` are as for [`JwtAuthenticators::from_flags`].
    ///
    /// # Errors
    /// When the file cannot be read or does not hold a valid configuration.
    pub fn open(
        path: &Path,
        own_issuer: &str,
        outside: Outside,
    ) -> Result<(Self, Arc<JwtAuthenticators>), ConfigError> {
        let file = Watched::open(path)?;
        let disallowed = vec![own_issuer.to_owned()];
        let set = follow(configuration::parse(file.content(), &disallowed)?, &outside)?;
        let current = Arc::new(JwtAuthenticators(RwLock::new(set)));
        let config = Self {
            file,
            disallowed,
            outside,
            current: Arc::clone(&current),
        };
        Ok((config, current))
    }

    /// Takes over new content of the file whenever there is some. Content that is not
    /// valid is logged and changes nothing.
    pub async fn follow(mut self) {
        let mut next = self.current.set();
        loop {
            let content = tokio::select! {
                content = self.file.changed() => content,
                () = self.current.adopt(&next) => return,
            };
            let parsed = configuration::parse(content, &self.disallowed);
            match parsed.and_then(|issuers| follow(issuers, &self.outside)) {
                Ok(parsed) => next = parsed,
                Err(error) => {
                    tracing::error!(%error, "the authentication configuration is not reloaded");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
