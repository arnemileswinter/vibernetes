//! Whom else the API server asks who a caller is and what they may do: the flags that
//! name configuration files, and applying a file again when it changes.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use v8s_api::time;
use v8s_apiserver::authn::{
    InvalidWebhook, TokenAuthenticator, WebhookTokenAuthenticator, WebhookTokenConfig,
};
use v8s_apiserver::authz::configuration::{AuthorizationConfig, ConfigError};
use v8s_apiserver::registry::Registry;
use vibernetes::supervise;

use crate::flags::{Flag, FlagError};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Access {
    authorization_config: Option<PathBuf>,
    token_webhook: Option<PathBuf>,
    token_webhook_version: Option<String>,
    token_webhook_cache_ttl: Option<Duration>,
}

/// The usage text of these flags.
pub const USAGE: &str = "\
flags for authentication and authorization by other systems:
  --authorization-config=<file>     an AuthorizationConfiguration: the authorizers and
                                    their order, webhooks among them (default: Node, RBAC)
  --authentication-token-webhook-config-file=<file>
                                    kubeconfig of a webhook that authenticates tokens
  --authentication-token-webhook-version=<version>
                                    the TokenReviews it speaks, v1 or v1beta1 (default
                                    v1beta1)
  --authentication-token-webhook-cache-ttl=<duration>
                                    how long its answers hold (default 2m)";

const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(120);

impl Access {
    pub const FLAGS: &[&str] = &[
        "authorization-config",
        "authentication-token-webhook-config-file",
        "authentication-token-webhook-version",
        "authentication-token-webhook-cache-ttl",
    ];

    /// Takes one of the flags [`Self::FLAGS`] names.
    pub fn take<I: Iterator<Item = String>>(&mut self, flag: Flag<'_, I>) -> Result<(), FlagError> {
        match flag.name() {
            "authorization-config" => self.authorization_config = Some(flag.value()?.into()),
            "authentication-token-webhook-config-file" => {
                self.token_webhook = Some(flag.value()?.into());
            }
            "authentication-token-webhook-version" => {
                self.token_webhook_version = Some(flag.value()?);
            }
            "authentication-token-webhook-cache-ttl" => {
                let ttl: time::Duration = flag.parse()?;
                self.token_webhook_cache_ttl = Some(ttl.to_std().unwrap_or_default());
            }
            _ => return Err(flag.unknown()),
        }
        Ok(())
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

    /// The authenticators for tokens the server did not issue itself. `audiences` are
    /// those the server answers to.
    pub fn token_authenticators(
        &self,
        audiences: &[String],
    ) -> Result<Vec<Arc<dyn TokenAuthenticator>>, InvalidWebhook> {
        let mut authenticators: Vec<Arc<dyn TokenAuthenticator>> = Vec::new();
        if let Some(kubeconfig) = &self.token_webhook {
            let config = WebhookTokenConfig {
                kubeconfig,
                version: self.token_webhook_version.as_deref().unwrap_or("v1beta1"),
                cache_ttl: self.token_webhook_cache_ttl.unwrap_or(DEFAULT_CACHE_TTL),
            };
            let webhook = WebhookTokenAuthenticator::new(&config, audiences.to_vec())?;
            authenticators.push(Arc::new(webhook));
        }
        Ok(authenticators)
    }
}
