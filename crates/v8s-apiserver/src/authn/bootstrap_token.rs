//! Bootstrap tokens: `<id>.<secret>` bearer tokens a node joins with,
//! checked against the token's Secret.

use std::time::{SystemTime, UNIX_EPOCH};

use v8s_api::time::Time;

use super::{AuthnError, LookupError, TokenAuthenticator, UserInfo};

pub(super) const USER_PREFIX: &str = "system:bootstrap:";
pub(super) const DEFAULT_GROUP: &str = "system:bootstrappers";
const EXTRA_GROUP_PREFIX: &str = "system:bootstrappers:";

/// The data of a `bootstrap.kubernetes.io/token` Secret, by its keys.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct BootstrapToken {
    /// `token-id`
    pub token_id: String,
    /// `token-secret`
    pub token_secret: String,
    /// `expiration`
    pub expiration: Option<String>,
    /// `usage-bootstrap-authentication`
    pub usage_authentication: Option<String>,
    /// `auth-extra-groups`
    pub extra_groups: Option<String>,
}

impl std::fmt::Debug for BootstrapToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BootstrapToken")
            .field("token_id", &self.token_id)
            .finish_non_exhaustive()
    }
}

pub trait BootstrapTokens: Send + Sync {
    /// The data of Secret `kube-system/bootstrap-token-<token_id>`, if it
    /// exists, has type `bootstrap.kubernetes.io/token` and is not being deleted.
    fn get(&self, token_id: &str) -> Result<Option<BootstrapToken>, LookupError>;
}

pub struct BootstrapTokenAuthenticator<T> {
    tokens: T,
}

impl<T: BootstrapTokens> BootstrapTokenAuthenticator<T> {
    pub fn new(tokens: T) -> Self {
        Self { tokens }
    }
}

impl<T: BootstrapTokens> TokenAuthenticator for BootstrapTokenAuthenticator<T> {
    fn authenticate_token(
        &self,
        token: &str,
        now: SystemTime,
    ) -> Result<Option<UserInfo>, AuthnError> {
        let Some((id, secret)) = split(token) else {
            return Ok(None);
        };
        let Some(stored) = self.tokens.get(id)? else {
            return Ok(None);
        };
        // Evaluated without regard to the other conditions, so that timing
        // tells nothing about how far a guess got.
        let secret_matches = v8s_crypto::ct::eq(stored.token_secret.as_bytes(), secret.as_bytes());
        let usable = secret_matches
            && stored.token_id == id
            && !expired(stored.expiration.as_deref(), now)
            && stored.usage_authentication.as_deref() == Some("true");
        let Some(groups) = groups(stored.extra_groups.as_deref()).filter(|_| usable) else {
            return Ok(None);
        };
        Ok(Some(UserInfo {
            name: format!("{USER_PREFIX}{id}"),
            groups,
            ..UserInfo::default()
        }))
    }

    fn is_meant(&self, token: &str) -> bool {
        split(token).is_some()
    }
}

/// `[a-z0-9]{6}\.[a-z0-9]{16}`
pub(super) fn split(token: &str) -> Option<(&str, &str)> {
    let (id, secret) = token.split_once('.')?;
    let lower_alphanumeric = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    };
    (id.len() == 6 && secret.len() == 16 && lower_alphanumeric(id) && lower_alphanumeric(secret))
        .then_some((id, secret))
}

/// An expiration that cannot be read counts as passed.
fn expired(expiration: Option<&str>, now: SystemTime) -> bool {
    let Some(expiration) = expiration.filter(|e| !e.is_empty()) else {
        return false;
    };
    let now = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    match expiration.parse::<Time>() {
        Ok(expiration) => i64::try_from(now).unwrap_or(i64::MAX) >= expiration.unix(),
        Err(_) => true,
    }
}

/// The default group and the valid extra groups, sorted; `None` if any extra group is invalid.
fn groups(extra: Option<&str>) -> Option<Vec<String>> {
    let mut groups = vec![DEFAULT_GROUP.to_owned()];
    for group in extra
        .unwrap_or_default()
        .split(',')
        .filter(|g| !g.is_empty())
    {
        // `system:bootstrappers:[a-z0-9:-]{0,255}[a-z0-9]`
        let rest = group.strip_prefix(EXTRA_GROUP_PREFIX)?;
        let valid = (1..=256).contains(&rest.len())
            && rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b':' || b == b'-')
            && rest
                .bytes()
                .last()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        if !valid {
            return None;
        }
        groups.push(group.to_owned());
    }
    groups.sort_unstable();
    groups.dedup();
    Some(groups)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    const ID: &str = "node01";
    const SECRET: &str = "0123456789abcdef";

    struct Stored(Option<BootstrapToken>);

    impl BootstrapTokens for Stored {
        fn get(&self, token_id: &str) -> Result<Option<BootstrapToken>, LookupError> {
            if token_id == "broken" {
                return Err(LookupError("store closed".to_owned()));
            }
            Ok(self.0.clone().filter(|_| token_id == ID))
        }
    }

    fn stored() -> BootstrapToken {
        BootstrapToken {
            token_id: ID.to_owned(),
            token_secret: SECRET.to_owned(),
            expiration: None,
            usage_authentication: Some("true".to_owned()),
            extra_groups: None,
        }
    }

    fn authenticate(stored: Option<BootstrapToken>, token: &str) -> Option<UserInfo> {
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        BootstrapTokenAuthenticator::new(Stored(stored))
            .authenticate_token(token, now)
            .unwrap()
    }

    #[test]
    fn valid_token_names_the_bootstrap_user() {
        let user = authenticate(Some(stored()), &format!("{ID}.{SECRET}")).unwrap();
        assert_eq!(user.name, "system:bootstrap:node01");
        assert_eq!(user.groups, ["system:bootstrappers"]);
        assert!(user.extra.is_empty());
    }

    #[test]
    fn extra_groups_are_added_sorted() {
        let token = BootstrapToken {
            extra_groups: Some(
                "system:bootstrappers:foo,system:bootstrappers:bar,system:bootstrappers:foo".into(),
            ),
            ..stored()
        };
        let user = authenticate(Some(token), &format!("{ID}.{SECRET}")).unwrap();
        assert_eq!(
            user.groups,
            [
                "system:bootstrappers",
                "system:bootstrappers:bar",
                "system:bootstrappers:foo"
            ]
        );
        for invalid in [
            "foo",
            "system:bootstrappers:",
            "system:bootstrappers:Foo",
            "system:bootstrappers:a-",
            "system:masters",
        ] {
            let token = BootstrapToken {
                extra_groups: Some(invalid.to_owned()),
                ..stored()
            };
            assert!(
                authenticate(Some(token), &format!("{ID}.{SECRET}")).is_none(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn tokens_that_do_not_match_are_not_identities() {
        let good = format!("{ID}.{SECRET}");
        assert!(authenticate(None, &good).is_none());
        assert!(authenticate(Some(stored()), &format!("{ID}.0123456789abcdeg")).is_none());
        for malformed in [
            "",
            "node01",
            "node01.short",
            "NODE01.0123456789abcdef",
            "node01.0123456789abcdef.x",
            "a.b.c",
        ] {
            assert!(
                authenticate(Some(stored()), malformed).is_none(),
                "{malformed}"
            );
        }
        let cases = [
            BootstrapToken {
                token_id: "other1".to_owned(),
                ..stored()
            },
            BootstrapToken {
                usage_authentication: None,
                ..stored()
            },
            BootstrapToken {
                usage_authentication: Some("false".to_owned()),
                ..stored()
            },
            BootstrapToken {
                expiration: Some("2023-11-14T22:13:20Z".to_owned()),
                ..stored()
            },
            BootstrapToken {
                expiration: Some("2001-01-01T00:00:00Z".to_owned()),
                ..stored()
            },
            BootstrapToken {
                expiration: Some("soon".to_owned()),
                ..stored()
            },
        ];
        for token in cases {
            assert!(
                authenticate(Some(token.clone()), &good).is_none(),
                "{token:?}"
            );
        }
        let later = BootstrapToken {
            expiration: Some("2023-11-14T22:13:21Z".to_owned()),
            ..stored()
        };
        assert!(authenticate(Some(later), &good).is_some());
    }

    #[test]
    fn lookup_failure_is_an_error_and_debug_hides_the_secret() {
        let result = BootstrapTokenAuthenticator::new(Stored(None))
            .authenticate_token("broken.0123456789abcdef", UNIX_EPOCH);
        assert!(matches!(result, Err(AuthnError::Lookup(_))));
        assert!(!format!("{:?}", stored()).contains(SECRET));
    }
}
