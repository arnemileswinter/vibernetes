//! Whom else the API server asks who a caller is and what they may do: the flags that
//! name configuration files, and applying a file again when it changes.

use std::path::PathBuf;

use v8s_apiserver::authz::configuration::{AuthorizationConfig, ConfigError};
use v8s_apiserver::registry::Registry;
use vibernetes::supervise;

use crate::flags::{Flag, FlagError};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Access {
    authorization_config: Option<PathBuf>,
}

impl Access {
    pub const FLAGS: &[&str] = &["authorization-config"];

    /// Takes one of the flags [`Self::FLAGS`] names.
    pub fn take<I: Iterator<Item = String>>(&mut self, flag: Flag<'_, I>) -> Result<(), FlagError> {
        match flag.name() {
            "authorization-config" => self.authorization_config = Some(flag.value()?.into()),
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
}
