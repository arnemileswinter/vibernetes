//! Standing node-join tokens: `<id>.<secret>` bearer tokens a server is given in a file,
//! for machines whose configuration exists before the cluster does. They are what a
//! bootstrap token is, a way to ask for a node's first certificate and nothing else, and
//! are in no object of the cluster: a server holds their digests in memory.

use std::sync::{Arc, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use v8s_api::time::Time;
use v8s_crypto::digest::sha384;

use super::bootstrap_token::{DEFAULT_GROUP, USER_PREFIX, split};
use super::{AuthnError, TokenAuthenticator, UserInfo};

struct Standing {
    id: String,
    secret: [u8; 48],
}

#[derive(Default)]
struct Accepted {
    tokens: Vec<Standing>,
    until: Option<Time>,
}

/// The standing tokens a server accepts. Clones accept the same.
#[derive(Clone, Default)]
pub struct AgentTokens(Arc<RwLock<Accepted>>);

impl AgentTokens {
    /// Accepts exactly `tokens`, each an id and its secret, from now on and, when given,
    /// until that time.
    pub fn accept(&self, tokens: &[(&str, &str)], until: Option<Time>) {
        let tokens = tokens
            .iter()
            .map(|(id, secret)| Standing {
                id: (*id).to_owned(),
                secret: sha384(secret.as_bytes()),
            })
            .collect();
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = Accepted { tokens, until };
    }
}

impl TokenAuthenticator for AgentTokens {
    fn authenticate_token(
        &self,
        token: &str,
        now: SystemTime,
    ) -> Result<Option<UserInfo>, AuthnError> {
        let Some((id, secret)) = split(token) else {
            return Ok(None);
        };
        let secret = sha384(secret.as_bytes());
        let accepted = self.0.read().unwrap_or_else(PoisonError::into_inner);
        let now = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let now = i64::try_from(now).unwrap_or(i64::MAX);
        let known = accepted
            .tokens
            .iter()
            .filter(|standing| standing.id == id)
            .any(|standing| v8s_crypto::ct::eq(&standing.secret, &secret));
        if !known || accepted.until.is_some_and(|until| now >= until.unix()) {
            return Ok(None);
        }
        Ok(Some(UserInfo {
            name: format!("{USER_PREFIX}{id}"),
            groups: vec![DEFAULT_GROUP.to_owned()],
            ..UserInfo::default()
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    const OLD: (&str, &str) = ("node01", "0123456789abcdef");
    const NEW: (&str, &str) = ("node02", "fedcba9876543210");

    fn user(tokens: &AgentTokens, (id, secret): (&str, &str), at: u64) -> Option<UserInfo> {
        tokens
            .authenticate_token(
                &format!("{id}.{secret}"),
                UNIX_EPOCH + Duration::from_secs(at),
            )
            .unwrap()
    }

    #[test]
    fn a_standing_token_is_the_identity_a_bootstrap_token_is() {
        let tokens = AgentTokens::default();
        assert!(user(&tokens, OLD, 0).is_none());
        tokens.accept(&[OLD], None);
        let found = user(&tokens, OLD, 4_000_000_000).unwrap();
        assert_eq!(found.name, "system:bootstrap:node01");
        assert_eq!(found.groups, ["system:bootstrappers"]);
        assert!(user(&tokens, (OLD.0, NEW.1), 0).is_none());
        assert!(user(&tokens, (NEW.0, OLD.1), 0).is_none());
        for malformed in ["", "node01", "node01.short", "node01.0123456789abcdef.x"] {
            let found = tokens.authenticate_token(malformed, UNIX_EPOCH).unwrap();
            assert!(found.is_none(), "{malformed}");
        }
    }

    #[test]
    fn tokens_are_exchanged_and_withdrawn_while_the_server_runs() {
        let tokens = AgentTokens::default();
        let served = tokens.clone();
        tokens.accept(&[OLD, NEW], None);
        assert!(user(&served, OLD, 0).is_some() && user(&served, NEW, 0).is_some());
        tokens.accept(&[NEW], None);
        assert!(user(&served, OLD, 0).is_none() && user(&served, NEW, 0).is_some());
        tokens.accept(&[], None);
        assert!(user(&served, NEW, 0).is_none());
    }

    #[test]
    fn an_end_that_was_set_holds() {
        let tokens = AgentTokens::default();
        tokens.accept(&[OLD], Some(Time::from_unix(1000)));
        assert!(user(&tokens, OLD, 999).is_some());
        assert!(user(&tokens, OLD, 1000).is_none());
    }
}
