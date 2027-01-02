//! Whom else the API server asks who a caller is and what they may do: the flags that
//! name configuration files, and applying a file again when it changes.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;
use v8s_api::cidr::Cidr;
use v8s_api::time;
use v8s_apiserver::authn::{
    AuthenticationConfig, InvalidWebhook, JwtAuthenticators, OidcFlags, TokenAuthenticator,
    WebhookTokenAuthenticator, WebhookTokenConfig,
};
use v8s_apiserver::authz::configuration::{AuthorizationConfig, ConfigError};
use v8s_apiserver::egress::Outside;
use v8s_apiserver::registry::Registry;
use v8s_apiserver::tls::{self, TlsError};
use v8s_crypto::cert::TrustBundle;
use vibernetes::supervise;

use crate::flags::{Flag, FlagError};

/// Why the token issuers or the webhook cannot be used as configured.
#[derive(Debug, Error)]
pub enum InvalidAccess {
    #[error("authentication-config file and oidc-* flags are mutually exclusive")]
    TwoSourcesOfIssuers,
    #[error("the token issuers: {0}")]
    Issuers(#[from] ConfigError),
    #[error("the token webhook: {0}")]
    Webhook(#[from] InvalidWebhook),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Access {
    authentication_config: Option<PathBuf>,
    oidc: OidcFlags,
    authorization_config: Option<PathBuf>,
    token_webhook: Option<PathBuf>,
    token_webhook_cache_ttl: Option<Duration>,
    extra_client_ca_file: Option<PathBuf>,
}

/// The usage text of these flags.
pub const USAGE: &str = "\
flags for authentication and authorization by other systems:
  --authentication-config=<file>    an AuthenticationConfiguration: the issuers whose
                                    JSON Web Tokens are accepted (default: none)
  --oidc-issuer-url=<url>           one such issuer instead of the file, with
  --oidc-client-id=<audience>       the audience its tokens have to name
  --oidc-ca-file=<file>             authorities of the issuer (default: the system's)
  --oidc-username-claim=<claim>     (default sub)
  --oidc-username-prefix=<prefix>   (default <issuer url>#, none for the claim email;
                                    - for none)
  --oidc-groups-claim=<claim>       (default: no groups)
  --oidc-groups-prefix=<prefix>     (default none)
  --oidc-signing-algs=<alg>,...     (default RS256)
  --oidc-required-claim=<claim>=<value>
                                    may be repeated
  --authorization-config=<file>     an AuthorizationConfiguration: the authorizers and
                                    their order, webhooks among them (default: Node, RBAC)
  --authentication-token-webhook-config-file=<file>
                                    kubeconfig of a webhook that authenticates tokens;
                                    it is sent v1 TokenReviews
  --authentication-token-webhook-cache-ttl=<duration>
                                    how long its answers hold (default 2m)
  --extra-client-ca-file=<file>     PEM bundle of further authorities whose client
                                    certificates name users and groups, none that begin
                                    with system: or vibernetes:; read at start
                                    (default: only the cluster's own)";

const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(120);

impl Access {
    pub const FLAGS: &[&str] = &[
        "authentication-config",
        "oidc-issuer-url",
        "oidc-client-id",
        "oidc-ca-file",
        "oidc-username-claim",
        "oidc-username-prefix",
        "oidc-groups-claim",
        "oidc-groups-prefix",
        "oidc-signing-algs",
        "oidc-required-claim",
        "authorization-config",
        "authentication-token-webhook-config-file",
        "authentication-token-webhook-cache-ttl",
        "extra-client-ca-file",
    ];

    /// Takes one of the flags [`Self::FLAGS`] names.
    pub fn take<I: Iterator<Item = String>>(&mut self, flag: Flag<'_, I>) -> Result<(), FlagError> {
        let oidc = &mut self.oidc;
        match flag.name() {
            "authentication-config" => self.authentication_config = Some(flag.value()?.into()),
            "oidc-issuer-url" => oidc.issuer_url = Some(flag.value()?),
            "oidc-client-id" => oidc.client_id = Some(flag.value()?),
            "oidc-ca-file" => oidc.ca_file = Some(flag.value()?.into()),
            "oidc-username-claim" => oidc.username_claim = Some(flag.value()?),
            "oidc-username-prefix" => oidc.username_prefix = Some(flag.value()?),
            "oidc-groups-claim" => oidc.groups_claim = Some(flag.value()?),
            "oidc-groups-prefix" => oidc.groups_prefix = Some(flag.value()?),
            "oidc-signing-algs" => {
                let algorithms = flag.value()?;
                oidc.signing_algs
                    .get_or_insert_default()
                    .extend(algorithms.split(',').map(str::to_owned));
            }
            "oidc-required-claim" => oidc.required_claims.push(flag.value()?),
            "authorization-config" => self.authorization_config = Some(flag.value()?.into()),
            "authentication-token-webhook-config-file" => {
                self.token_webhook = Some(flag.value()?.into());
            }
            "authentication-token-webhook-cache-ttl" => {
                let ttl: time::Duration = flag.parse()?;
                self.token_webhook_cache_ttl = Some(ttl.to_std().unwrap_or_default());
            }
            "extra-client-ca-file" => self.extra_client_ca_file = Some(flag.value()?.into()),
            _ => return Err(flag.unknown()),
        }
        Ok(())
    }

    /// The authorities besides the cluster's own whose client certificates name users.
    pub fn client_authorities(&self) -> Result<TrustBundle, TlsError> {
        match &self.extra_client_ca_file {
            Some(path) => tls::client_authorities(path),
            None => Ok(TrustBundle::new([])?),
        }
    }

    /// Puts the configured authorizers in place, now and whenever their file changes.
    pub fn authorize(&self, registry: &Registry) -> Result<(), ConfigError> {
        let Some(path) = &self.authorization_config else {
            return Ok(());
        };
        let (mut config, chain) = AuthorizationConfig::open(path)?;
        registry.set_authorizers(chain);
        let registry = registry.clone();
        supervise::critical("authorization-config", async move {
            loop {
                registry.set_authorizers(config.changed().await);
            }
        });
        Ok(())
    }

    fn jwt_authenticators(
        &self,
        issuer: &str,
        outside: Outside,
    ) -> Result<Option<Arc<JwtAuthenticators>>, InvalidAccess> {
        let from_flags = JwtAuthenticators::from_flags(&self.oidc, issuer, &outside)?;
        let Some(path) = &self.authentication_config else {
            return Ok(from_flags);
        };
        if from_flags.is_some() {
            return Err(InvalidAccess::TwoSourcesOfIssuers);
        }
        let (config, authenticators) = AuthenticationConfig::open(path, issuer, outside)?;
        supervise::critical("authentication-config", config.follow());
        Ok(Some(authenticators))
    }

    /// The authenticators for tokens the server did not issue itself. `issuer` names the
    /// server as the issuer and the audience of its own; `internal` are the networks
    /// that nothing in a token may lead to.
    pub fn token_authenticators(
        &self,
        issuer: &str,
        internal: Vec<Cidr>,
    ) -> Result<Vec<Arc<dyn TokenAuthenticator>>, InvalidAccess> {
        let mut authenticators: Vec<Arc<dyn TokenAuthenticator>> = Vec::new();
        if let Some(issuers) = self.jwt_authenticators(issuer, Outside::new(internal))? {
            authenticators.push(issuers);
        }
        if let Some(kubeconfig) = &self.token_webhook {
            let config = WebhookTokenConfig {
                kubeconfig,
                cache_ttl: self.token_webhook_cache_ttl.unwrap_or(DEFAULT_CACHE_TTL),
            };
            let webhook = WebhookTokenAuthenticator::new(&config, vec![issuer.to_owned()])?;
            authenticators.push(Arc::new(webhook));
        }
        Ok(authenticators)
    }
}
