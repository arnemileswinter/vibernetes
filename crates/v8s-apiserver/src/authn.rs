//! Authentication: who a request comes from.
//!
//! An [`Authenticator`] looks at the credentials of one kind and answers
//! with a user, with "not mine" (`Ok(None)`), or with an error when the
//! credential is of its kind but invalid. A [`Chain`] asks them in order;
//! a request with an invalid credential is rejected, and so is one with none
//! at all, unless it asks for health or version and those are opened.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::SystemTime;

use http::HeaderMap;
use http::header::AUTHORIZATION;
use thiserror::Error;

use crate::tls::PeerCertificate;

mod agent_token;
mod attempts;
mod bootstrap_token;
mod jwt;
mod legacy_token;
mod oidc;
mod request_header;
mod service_account;
mod webhook;
mod x509;

pub use agent_token::{AgentToken, AgentTokens};
pub use attempts::{JoinAttempts, join_token_id};
pub use bootstrap_token::{
    BootstrapToken, BootstrapTokenAuthenticator, BootstrapTokens, NODE_NAMES_EXTRA, NODE_NAMES_KEY,
};
pub(crate) use legacy_token::METRICS as LEGACY_TOKEN_METRICS;
pub use oidc::{AuthenticationConfig, JwtAuthenticators, OidcFlags};
pub use request_header::{RequestHeader, RequestHeaderConfig};
pub use service_account::{
    Binding, BoundKind, ExpiredBearer, IssuedToken, JWKS_CONTENT_TYPE, JWKS_PATH, LiveObject,
    OPENID_CONFIGURATION_PATH, OPENID_MAX_AGE_SECONDS, ObjectRef, OpenIdMetadata,
    OpenIdMetadataError, ServiceAccountLookup, TokenError, TokenIssuer, TokenSpec, TokenVerifier,
    Verified,
};
pub(crate) use service_account::{METRICS as PROJECTED_TOKEN_METRICS, NODE_NAME_KEY};
pub use webhook::{InvalidWebhook, WebhookTokenAuthenticator, WebhookTokenConfig};
pub use x509::{NodeKeys, X509};

pub const ANONYMOUS_USER: &str = "system:anonymous";
pub const UNAUTHENTICATED_GROUP: &str = "system:unauthenticated";
pub const AUTHENTICATED_GROUP: &str = "system:authenticated";
/// Extra key naming the credential a request was authenticated with.
pub const CREDENTIAL_ID_KEY: &str = "authentication.kubernetes.io/credential-id";

/// An authenticated identity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserInfo {
    pub name: String,
    pub uid: String,
    pub groups: Vec<String>,
    pub extra: BTreeMap<String, Vec<String>>,
}

/// What a request presents to prove its identity.
#[derive(Debug, Clone, Copy)]
pub struct Credentials<'a> {
    /// The client certificate verified by the TLS handshake, if any.
    pub peer_certificate: Option<&'a PeerCertificate>,
    pub headers: &'a HeaderMap,
    pub now: SystemTime,
}

/// A failed lookup in the state a credential is checked against.
#[derive(Debug, Error)]
#[error("{0}")]
pub struct LookupError(pub String);

/// Why a presented credential was rejected. Never carries the credential.
#[derive(Debug, Error)]
pub enum AuthnError {
    #[error("no credentials")]
    NoCredentials,
    #[error("invalid bearer token")]
    InvalidBearerToken,
    #[error("client certificate is not issued by the cluster authority")]
    UntrustedCertificate,
    #[error("client certificate has expired")]
    CertificateExpired,
    #[error(
        "client certificate of a further authority names {0:?}: only the cluster's own \
         authority vouches for names that begin with system: or vibernetes:"
    )]
    ReservedName(String),
    #[error("expected 1 UID, but found multiple: {0:?}")]
    MultipleCertificateUids(Vec<String>),
    #[error("UID cannot be an empty string")]
    EmptyCertificateUid,
    #[error(
        "node {0:?}: the client certificate is over a key that is not, or no longer, the \
         node's (`vibernetes node list` shows who is)"
    )]
    NotTheNode(String),
    #[error("x509: subject with cn={0} is not in the allowed list")]
    ProxyNotAllowed(String),
    /// What another server, or the configuration for its tokens, has against a token.
    #[error("{0}")]
    Refused(String),
    /// Never the end of a decision; see `settle`.
    #[error("the authentication is not decided yet")]
    Undecided,
    #[error(transparent)]
    Token(#[from] TokenError),
    #[error(transparent)]
    Lookup(#[from] LookupError),
}

impl AuthnError {
    /// Whom the service account token names that was refused for its age.
    pub fn expired_bearer(&self) -> Option<&ExpiredBearer> {
        match self {
            Self::Token(TokenError::Expired(bearer)) => Some(bearer),
            _ => None,
        }
    }
}

pub trait Authenticator: Send + Sync {
    /// `Ok(None)` when the request carries no credential of this kind.
    fn authenticate(&self, credentials: &Credentials<'_>) -> Result<Option<UserInfo>, AuthnError>;

    /// Whether there is a join token with this id, good or not. One that cannot be looked
    /// up may exist.
    fn knows_join_token(&self, _id: &str) -> bool {
        false
    }
}

/// Checks one kind of bearer token.
pub trait TokenAuthenticator: Send + Sync {
    /// `Ok(None)` when the token is not of this kind.
    fn authenticate_token(
        &self,
        token: &str,
        now: SystemTime,
    ) -> Result<Option<UserInfo>, AuthnError>;

    /// Whether there is a join token with this id, good or not. One that cannot be looked
    /// up may exist.
    fn knows_join_token(&self, _id: &str) -> bool {
        false
    }

    /// As [`TokenAuthenticator::authenticate_token`] for a caller that accepts
    /// `audiences` in place of the server's own: with the user come those of them the
    /// token is valid for. `None` for a kind of token that is bound to no audience.
    fn authenticate_for(
        &self,
        _token: &str,
        _audiences: &[String],
        _now: SystemTime,
    ) -> Option<Result<Option<Reviewed>, AuthnError>> {
        None
    }

    /// Whether the token says of itself that it is one for this authenticator, good or
    /// not. Such a token is shown to no authenticator that passes tokens on.
    fn is_meant(&self, _token: &str) -> bool {
        false
    }

    /// Whether this authenticator shows tokens to another server.
    fn passes_on(&self) -> bool {
        false
    }
}

/// Those of `authenticators` that may see the token, in order.
pub(crate) fn may_see<'a>(
    authenticators: &'a [Box<dyn TokenAuthenticator>],
    token: &str,
) -> impl Iterator<Item = &'a dyn TokenAuthenticator> {
    let meant = authenticators.iter().any(|one| one.is_meant(token));
    authenticators
        .iter()
        .map(|one| -> &'a dyn TokenAuthenticator { &**one })
        .filter(move |one| !(meant && one.passes_on()))
}

/// A user and the audiences their token was found valid for.
pub type Reviewed = (UserInfo, Vec<String>);

/// Authenticators in order. A request without credentials is refused, unless health
/// checks are open to it.
pub struct Chain {
    authenticators: Vec<Box<dyn Authenticator>>,
    anonymous_health_checks: bool,
}

/// Whether the path is one a load balancer asks to learn if the server is up.
fn is_health_check(path: &str) -> bool {
    ["/healthz", "/livez", "/readyz", "/version"]
        .iter()
        .any(|open| {
            path.strip_prefix(open)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
}

impl Chain {
    pub fn new(authenticators: Vec<Box<dyn Authenticator>>) -> Self {
        Self {
            authenticators,
            anonymous_health_checks: false,
        }
    }

    /// Lets requests without credentials reach health and version, as the anonymous
    /// user, and nothing else.
    #[must_use]
    pub fn with_anonymous_health_checks(mut self, open: bool) -> Self {
        self.anonymous_health_checks = open;
        self
    }

    /// Whether there is a join token with this id, good or not.
    #[must_use]
    pub fn knows_join_token(&self, id: &str) -> bool {
        let mut authenticators = self.authenticators.iter();
        authenticators.any(|authenticator| authenticator.knows_join_token(id))
    }

    /// The first identity an authenticator establishes, marked as
    /// authenticated. When none does: the first rejection if a credential
    /// was presented; otherwise the anonymous user where `path` is open to it.
    pub fn authenticate(
        &self,
        credentials: &Credentials<'_>,
        path: &str,
    ) -> Result<UserInfo, AuthnError> {
        let mut rejection = None;
        for authenticator in &self.authenticators {
            match authenticator.authenticate(credentials) {
                Ok(Some(user)) => return Ok(mark_authenticated(user)),
                Ok(None) => {}
                Err(error) => {
                    rejection.get_or_insert(error);
                }
            }
        }
        match rejection {
            Some(error) => Err(error),
            None if !self.anonymous_health_checks || !is_health_check(path) => {
                Err(AuthnError::NoCredentials)
            }
            None => Ok(UserInfo {
                name: ANONYMOUS_USER.to_owned(),
                groups: vec![UNAUTHENTICATED_GROUP.to_owned()],
                ..UserInfo::default()
            }),
        }
    }
}

/// Adds `system:authenticated` unless the identity already says what it is.
pub(crate) fn mark_authenticated(mut user: UserInfo) -> UserInfo {
    let marked = user.name == ANONYMOUS_USER
        || user
            .groups
            .iter()
            .any(|g| g == AUTHENTICATED_GROUP || g == UNAUTHENTICATED_GROUP);
    if !marked {
        user.groups.push(AUTHENTICATED_GROUP.to_owned());
    }
    user
}

impl<T: TokenAuthenticator + ?Sized> TokenAuthenticator for Arc<T> {
    fn authenticate_token(
        &self,
        token: &str,
        now: SystemTime,
    ) -> Result<Option<UserInfo>, AuthnError> {
        (**self).authenticate_token(token, now)
    }

    fn authenticate_for(
        &self,
        token: &str,
        audiences: &[String],
        now: SystemTime,
    ) -> Option<Result<Option<Reviewed>, AuthnError>> {
        (**self).authenticate_for(token, audiences, now)
    }

    fn is_meant(&self, token: &str) -> bool {
        (**self).is_meant(token)
    }

    fn knows_join_token(&self, id: &str) -> bool {
        (**self).knows_join_token(id)
    }

    fn passes_on(&self) -> bool {
        (**self).passes_on()
    }
}

/// The `Authorization: Bearer` header, checked against token authenticators in order.
pub struct BearerToken {
    authenticators: Vec<Box<dyn TokenAuthenticator>>,
}

impl BearerToken {
    pub fn new(authenticators: Vec<Box<dyn TokenAuthenticator>>) -> Self {
        Self { authenticators }
    }
}

impl Authenticator for BearerToken {
    fn authenticate(&self, credentials: &Credentials<'_>) -> Result<Option<UserInfo>, AuthnError> {
        let Some(token) = bearer_token(credentials.headers) else {
            return Ok(None);
        };
        let mut rejection = None;
        for authenticator in may_see(&self.authenticators, token) {
            match authenticator.authenticate_token(token, credentials.now) {
                Ok(Some(user)) => return Ok(Some(user)),
                Ok(None) => {}
                Err(error) => {
                    rejection.get_or_insert(error);
                }
            }
        }
        Err(rejection.unwrap_or(AuthnError::InvalidBearerToken))
    }

    fn knows_join_token(&self, id: &str) -> bool {
        let mut authenticators = self.authenticators.iter();
        authenticators.any(|authenticator| authenticator.knows_join_token(id))
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?.trim();
    let mut parts = value.splitn(3, ' ');
    let scheme = parts.next()?;
    let token = parts.next()?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

/// Removes every header that carries a credential or an asserted identity,
/// so that nothing behind authentication can read or forward them.
pub fn clear_credentials(headers: &mut HeaderMap, request_header: &RequestHeaderConfig) {
    headers.remove(AUTHORIZATION);
    request_header.clear(headers);
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(Result<Option<&'static str>, ()>);

    impl Authenticator for Fixed {
        fn authenticate(&self, _: &Credentials<'_>) -> Result<Option<UserInfo>, AuthnError> {
            match self.0 {
                Ok(name) => Ok(name.map(|name| UserInfo {
                    name: name.to_owned(),
                    ..UserInfo::default()
                })),
                Err(()) => Err(AuthnError::InvalidBearerToken),
            }
        }
    }

    impl TokenAuthenticator for Fixed {
        fn authenticate_token(
            &self,
            token: &str,
            _: SystemTime,
        ) -> Result<Option<UserInfo>, AuthnError> {
            match self.0 {
                Ok(Some(expected)) if expected == token => Ok(Some(UserInfo {
                    name: "token-user".to_owned(),
                    ..UserInfo::default()
                })),
                Ok(_) => Ok(None),
                Err(()) => Err(AuthnError::CertificateExpired),
            }
        }
    }

    /// Knows every token it is shown.
    struct Webhook;

    impl TokenAuthenticator for Webhook {
        fn authenticate_token(
            &self,
            _: &str,
            _: SystemTime,
        ) -> Result<Option<UserInfo>, AuthnError> {
            Ok(Some(UserInfo::default()))
        }

        fn passes_on(&self) -> bool {
            true
        }
    }

    #[test]
    fn a_shared_authenticator_says_which_join_tokens_it_knows() {
        struct Known;
        impl TokenAuthenticator for Known {
            fn authenticate_token(
                &self,
                _: &str,
                _: SystemTime,
            ) -> Result<Option<UserInfo>, AuthnError> {
                Ok(None)
            }

            fn knows_join_token(&self, id: &str) -> bool {
                id == "node01"
            }
        }
        let shared: Arc<dyn TokenAuthenticator> = Arc::new(Known);
        let chain = Chain::new(vec![Box::new(BearerToken::new(vec![Box::new(shared)]))]);
        assert!(chain.knows_join_token("node01"));
        assert!(!chain.knows_join_token("node02"));
    }

    struct NoBootstrapTokens;

    impl BootstrapTokens for NoBootstrapTokens {
        fn get(&self, _: &str) -> Result<Option<BootstrapToken>, LookupError> {
            Ok(None)
        }
    }

    #[test]
    fn tokens_meant_for_this_server_are_shown_to_no_other() {
        let authenticator = BearerToken::new(vec![
            Box::new(BootstrapTokenAuthenticator::new(NoBootstrapTokens)),
            Box::new(Arc::new(Webhook)),
        ]);
        for (token, known) in [
            ("opaque", true),
            ("abcdef.0123456789abcdef", false),
            ("abcdef.0123456789abcde", true),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
            let credentials = Credentials {
                peer_certificate: None,
                headers: &headers,
                now: SystemTime::UNIX_EPOCH,
            };
            let user = authenticator.authenticate(&credentials);
            assert_eq!(matches!(user, Ok(Some(_))), known, "{token}");
        }
    }

    fn run_at(chain: &Chain, headers: &HeaderMap, path: &str) -> Result<UserInfo, AuthnError> {
        let credentials = Credentials {
            peer_certificate: None,
            headers,
            now: SystemTime::UNIX_EPOCH,
        };
        chain.authenticate(&credentials, path)
    }

    fn run(chain: &Chain, headers: &HeaderMap) -> Result<UserInfo, AuthnError> {
        run_at(chain, headers, "/api/v1/pods")
    }

    fn chain(results: Vec<Result<Option<&'static str>, ()>>) -> Chain {
        Chain::new(
            results
                .into_iter()
                .map(|r| Box::new(Fixed(r)) as Box<dyn Authenticator>)
                .collect(),
        )
    }

    #[test]
    fn no_credentials_is_nobody() {
        let none = HeaderMap::new();
        for path in ["/api/v1/pods", "/healthz", "/version", "/"] {
            for chain in [chain(vec![Ok(None), Ok(None)]), chain(vec![])] {
                let result = run_at(&chain, &none, path);
                assert!(matches!(result, Err(AuthnError::NoCredentials)), "{path}");
            }
        }
    }

    #[test]
    fn health_checks_can_be_opened_to_the_anonymous_user_and_nothing_else() {
        // A credential that is refused is not turned into the anonymous user.
        let refusing = chain(vec![Err(())]).with_anonymous_health_checks(true);
        assert!(run_at(&refusing, &HeaderMap::new(), "/healthz").is_err());

        let chain = chain(vec![Ok(None)]).with_anonymous_health_checks(true);
        let none = HeaderMap::new();
        for path in [
            "/healthz",
            "/healthz/etcd",
            "/livez",
            "/readyz",
            "/readyz/leader",
            "/version",
        ] {
            let user = run_at(&chain, &none, path).unwrap();
            assert_eq!(user.name, "system:anonymous", "{path}");
            assert_eq!(user.groups, ["system:unauthenticated"]);
        }
        for path in [
            "/",
            "/api",
            "/apis",
            "/api/v1/pods",
            "/healthzz",
            "/versions",
            "/openid/v1/jwks",
            "/metrics",
        ] {
            let result = run_at(&chain, &none, path);
            assert!(matches!(result, Err(AuthnError::NoCredentials)), "{path}");
        }
    }

    #[test]
    fn first_identity_wins_and_is_marked_authenticated() {
        let user = run(
            &chain(vec![Ok(None), Err(()), Ok(Some("jane")), Ok(Some("joe"))]),
            &HeaderMap::new(),
        );
        let user = user.unwrap();
        assert_eq!(user.name, "jane");
        assert_eq!(user.groups, ["system:authenticated"]);
    }

    #[test]
    fn rejected_credential_is_never_anonymous() {
        let result = run(&chain(vec![Ok(None), Err(()), Ok(None)]), &HeaderMap::new());
        assert!(matches!(result, Err(AuthnError::InvalidBearerToken)));
    }

    #[test]
    fn authenticated_group_is_added_once() {
        let cases: [(&str, &[&str], &[&str]); 5] = [
            ("jane", &[], &["system:authenticated"]),
            ("jane", &["devs"], &["devs", "system:authenticated"]),
            (
                "jane",
                &["system:authenticated", "devs"],
                &["system:authenticated", "devs"],
            ),
            (
                "jane",
                &["system:unauthenticated"],
                &["system:unauthenticated"],
            ),
            ("system:anonymous", &["devs"], &["devs"]),
        ];
        for (name, groups, expected) in cases {
            let user = mark_authenticated(UserInfo {
                name: name.to_owned(),
                groups: groups.iter().map(|g| (*g).to_owned()).collect(),
                ..UserInfo::default()
            });
            assert_eq!(user.groups, expected);
        }
    }

    #[test]
    fn bearer_header_forms() {
        let token = |value: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert(AUTHORIZATION, value.parse().unwrap());
            bearer_token(&headers).map(str::to_owned)
        };
        assert_eq!(token("Bearer 123").as_deref(), Some("123"));
        assert_eq!(token("bearer 123").as_deref(), Some("123"));
        assert_eq!(token("BEARER 123").as_deref(), Some("123"));
        assert_eq!(token("  Bearer 123  ").as_deref(), Some("123"));
        assert_eq!(token("Bearer 123 456").as_deref(), Some("123"));
        assert_eq!(token("Bearer"), None);
        assert_eq!(token("Bearer  123"), None);
        assert_eq!(token("Basic 123"), None);
        assert_eq!(token("Bearer123"), None);
        assert_eq!(bearer_token(&HeaderMap::new()), None);
    }

    #[test]
    fn bearer_tokens_are_tried_in_order_and_unknown_ones_rejected() {
        let authenticator = BearerToken::new(vec![
            Box::new(Fixed(Ok(Some("a")))),
            Box::new(Fixed(Ok(Some("b")))),
        ]);
        let with = |value: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert(AUTHORIZATION, value.parse().unwrap());
            authenticator.authenticate(&Credentials {
                peer_certificate: None,
                headers: &headers,
                now: SystemTime::UNIX_EPOCH,
            })
        };
        assert_eq!(with("Bearer b").unwrap().unwrap().name, "token-user");
        assert!(matches!(
            with("Bearer c"),
            Err(AuthnError::InvalidBearerToken)
        ));
        assert!(matches!(with("Basic b"), Ok(None)));

        // The rejection of the authenticator that knew the token is kept.
        let failing = BearerToken::new(vec![Box::new(Fixed(Ok(None))), Box::new(Fixed(Err(())))]);
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, "Bearer x".parse().unwrap());
        let result = failing.authenticate(&Credentials {
            peer_certificate: None,
            headers: &headers,
            now: SystemTime::UNIX_EPOCH,
        });
        assert!(matches!(result, Err(AuthnError::CertificateExpired)));
    }
}
