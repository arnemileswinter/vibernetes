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
use std::time::SystemTime;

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

fn refused(reason: &str) -> AuthnError {
    AuthnError::Refused(format!("oidc: {reason}"))
}

fn host(url: &str) -> Option<String> {
    let host = url.parse::<Uri>().ok()?.host()?.to_owned();
    Some(host.trim_matches(['[', ']']).to_owned())
}

/// A configured issuer with the task that follows it, which ends with it.
struct Followed {
    provider: Arc<Provider>,
    task: JoinHandle<()>,
}

impl Drop for Followed {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Authenticates the tokens of one issuer.
struct JwtAuthenticator {
    issuer: String,
    requirements: Requirements,
    mapping: claims::Mapping,
    followed: Arc<Followed>,
    resolver: Arc<Resolver>,
    asker: Asker,
}

impl JwtAuthenticator {
    /// `former` is what there was for the same URL. Only the keys of the issuer outlive it.
    fn new(issuer: Issuer, outside: &Outside, former: Option<&Self>) -> Result<Self, ConfigError> {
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
        let former = former.map(|former| &former.followed);
        let followed = match former.filter(|former| former.provider.is_same(&provider)) {
            Some(same) => Arc::clone(same),
            None => {
                if let Some(former) = former {
                    provider.begin_with_keys_of(&former.provider);
                }
                let provider = Arc::new(provider);
                Arc::new(Followed {
                    task: tokio::spawn(Arc::clone(&provider).follow()),
                    provider,
                })
            }
        };
        Ok(Self {
            issuer: url,
            requirements,
            mapping,
            followed,
            resolver: Arc::new(resolver),
            asker: Asker::new(),
        })
    }

    fn check_signature(
        &self,
        candidate: &Candidate<'_>,
        now: SystemTime,
    ) -> Result<(), AuthnError> {
        let (generation, keys) = self
            .followed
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
            let provider = Arc::clone(&self.followed.provider);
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

type Set = Arc<[JwtAuthenticator]>;

/// The authenticators of `issuers`, which take the place of `former`.
fn follow(issuers: Vec<Issuer>, outside: &Outside, former: &Set) -> Result<Set, ConfigError> {
    issuers
        .into_iter()
        .map(|issuer| {
            let former = former.iter().find(|former| former.issuer == issuer.url);
            JwtAuthenticator::new(issuer, outside, former)
        })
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
        let set = follow(vec![issuer], outside, &Set::default())?;
        Ok(Some(Arc::new(Self(RwLock::new(set)))))
    }

    fn set(&self) -> Set {
        Arc::clone(&self.0.read().unwrap_or_else(PoisonError::into_inner))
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
            .find(|known| candidate.issuer() == Some(known.issuer.as_str()));
        match issued {
            None => Ok(None),
            Some(known) => known.authenticate(candidate, now).map(Some),
        }
    }

    fn is_meant(&self, token: &str) -> bool {
        let set = self.set();
        !set.is_empty()
            && jwt::unverified_issuer(token)
                .is_some_and(|name| set.iter().any(|known| known.issuer == token::issuer(&name)))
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
        let issuers = configuration::parse(file.content(), &disallowed)?;
        let set = follow(issuers, &outside, &Set::default())?;
        let current = Arc::new(JwtAuthenticators(RwLock::new(set)));
        let config = Self {
            file,
            disallowed,
            outside,
            current: Arc::clone(&current),
        };
        Ok((config, current))
    }

    /// Takes over new content of the file whenever there is some: at once and as a whole,
    /// so that no token is judged by what the file no longer says. An issuer that is new
    /// has no keys until it is discovered. Content that is not valid is logged and changes
    /// nothing.
    pub async fn follow(mut self) {
        loop {
            let content = self.file.changed().await;
            let reloaded = configuration::parse(content, &self.disallowed)
                .and_then(|issuers| follow(issuers, &self.outside, &self.current.set()));
            match reloaded {
                Ok(set) => {
                    *self
                        .current
                        .0
                        .write()
                        .unwrap_or_else(PoisonError::into_inner) = set;
                    tracing::info!("the authentication configuration was reloaded");
                }
                Err(error) => {
                    tracing::error!(%error, "the authentication configuration is not reloaded");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
