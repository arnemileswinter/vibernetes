//! Standing node-join tokens: `<id>.<secret>` bearer tokens a server is given in a file,
//! for machines whose configuration exists before the cluster does. They are what a
//! bootstrap token is, a way to ask for a node's first certificate and nothing else, and
//! are in no object of the cluster: a server holds their digests in memory.

use std::sync::{Arc, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use v8s_api::time::Time;
use v8s_crypto::digest::sha384;

use super::bootstrap_token::{DEFAULT_GROUP, USER_PREFIX, limited_to, split};
use super::{AuthnError, TokenAuthenticator, UserInfo};

/// A token as its file declares it.
#[derive(Clone, Copy)]
pub struct AgentToken<'a> {
    pub id: &'a str,
    pub secret: &'a str,
    /// The only nodes a machine may join as with it.
    pub nodes: Option<&'a [String]>,
}

struct Standing {
    id: String,
    secret: [u8; 48],
    nodes: Option<Vec<String>>,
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
    /// Accepts exactly `tokens` from now on and, when given, until that time.
    pub fn accept(&self, tokens: &[AgentToken<'_>], until: Option<Time>) {
        let tokens = tokens
            .iter()
            .map(|token| Standing {
                id: token.id.to_owned(),
                secret: sha384(token.secret.as_bytes()),
                nodes: token.nodes.map(<[String]>::to_vec),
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
            .find(|standing| v8s_crypto::ct::eq(&standing.secret, &secret));
        let Some(known) = known.filter(|_| accepted.until.is_none_or(|end| now < end.unix()))
        else {
            return Ok(None);
        };
        Ok(Some(UserInfo {
            name: format!("{USER_PREFIX}{id}"),
            groups: vec![DEFAULT_GROUP.to_owned()],
            extra: limited_to(known.nodes.as_deref()),
            ..UserInfo::default()
        }))
    }

    fn knows_join_token(&self, id: &str) -> bool {
        let accepted = self.0.read().unwrap_or_else(PoisonError::into_inner);
        accepted.tokens.iter().any(|standing| standing.id == id)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    const OLD: AgentToken<'_> = token("node01", "0123456789abcdef");
    const NEW: AgentToken<'_> = token("node02", "fedcba9876543210");

    const fn token(id: &'static str, secret: &'static str) -> AgentToken<'static> {
        AgentToken {
            id,
            secret,
            nodes: None,
        }
    }

    fn user(tokens: &AgentTokens, token: AgentToken<'_>, at: u64) -> Option<UserInfo> {
        let AgentToken { id, secret, .. } = token;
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
        assert!(found.extra.is_empty());
        assert!(user(&tokens, token(OLD.id, NEW.secret), 0).is_none());
        assert!(user(&tokens, token(NEW.id, OLD.secret), 0).is_none());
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
    fn a_token_for_certain_nodes_says_so() {
        let tokens = AgentTokens::default();
        let nodes = ["n1".to_owned(), "n2".to_owned()];
        let limited = AgentToken {
            nodes: Some(&nodes),
            ..OLD
        };
        tokens.accept(&[limited, NEW], None);
        let found = user(&tokens, limited, 0).unwrap();
        assert_eq!(found.extra["vibernetes.io/node-names"], nodes);
        assert!(user(&tokens, NEW, 0).unwrap().extra.is_empty());
    }

    #[test]
    fn an_end_that_was_set_holds() {
        let tokens = AgentTokens::default();
        tokens.accept(&[OLD], Some(Time::from_unix(1000)));
        assert!(user(&tokens, OLD, 999).is_some());
        assert!(user(&tokens, OLD, 1000).is_none());
    }
}
