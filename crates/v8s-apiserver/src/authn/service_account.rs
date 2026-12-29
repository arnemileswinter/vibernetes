//! Service account tokens: issuing bound tokens, verifying them, and the
//! OpenID discovery documents relying parties verify them with.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;
use v8s_crypto::key::{Jwk, KeyError, KeySet, PrivateKey};
use v8s_metrics::{CounterVec, Group};

use super::legacy_token;
use super::{
    AuthnError, CREDENTIAL_ID_KEY, LookupError, Reviewed, TokenAuthenticator, UserInfo, jwt,
};
use crate::remarks;

pub const OPENID_CONFIGURATION_PATH: &str = "/.well-known/openid-configuration";
pub const JWKS_PATH: &str = "/openid/v1/jwks";
pub const JWKS_CONTENT_TYPE: &str = "application/jwk-set+json";
/// How long relying parties may cache the discovery documents.
pub const OPENID_MAX_AGE_SECONDS: u32 = 3600;

/// Tolerated clock difference, and how long a deleted object still counts.
const LEEWAY: i64 = 60;

const POD_NAME_KEY: &str = "authentication.kubernetes.io/pod-name";
const POD_UID_KEY: &str = "authentication.kubernetes.io/pod-uid";
/// Names the node of the pod a token was issued for.
pub(crate) const NODE_NAME_KEY: &str = "authentication.kubernetes.io/node-name";
const NODE_UID_KEY: &str = "authentication.kubernetes.io/node-uid";

static STALE: CounterVec<0> = CounterVec::new(
    "serviceaccount_stale_tokens_total",
    "Cumulative stale projected service account tokens used",
    [],
    1,
    (),
);
static VALID: CounterVec<0> = CounterVec::new(
    "serviceaccount_valid_tokens_total",
    "Cumulative valid projected service account tokens used",
    [],
    1,
    (),
);
static EXPIRED: CounterVec<0> = CounterVec::new(
    "serviceaccount_expired_tokens_total",
    "Cumulative service account tokens refused because they had expired",
    [],
    1,
    (),
);
pub(crate) static METRICS: Group = Group(&[&STALE, &VALID, &EXPIRED]);

/// Notes the use of a token that is to be replaced from `warn_after` on, as those projected
/// into pods are. Returns by how many seconds it is late.
fn note_projected(subject: &str, warn_after: i64, now: i64) -> Option<i64> {
    if now <= warn_after {
        VALID.get().inc();
        return None;
    }
    let late = now - warn_after;
    remarks::annotate(
        "authentication.k8s.io/stale-token",
        &format!("subject: {subject}, seconds after warning threshold: {late}"),
    );
    STALE.get().inc();
    Some(late)
}

/// Name and UID of an object a token refers to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectRef {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uid: String,
}

/// The object whose deletion invalidates a token before it expires.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Binding {
    #[default]
    None,
    /// A pod, with the node it runs on when that is known.
    Pod {
        pod: ObjectRef,
        node: Option<ObjectRef>,
    },
    Secret(ObjectRef),
    Node(ObjectRef),
}

/// Whom an expired token names, from its signed claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiredBearer {
    pub namespace: String,
    pub service_account: String,
    /// The pod the token was issued for, if it was issued for one.
    pub pod: Option<String>,
    pub seconds_ago: i64,
}

/// What a token is issued for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenSpec<'a> {
    pub namespace: &'a str,
    pub service_account: &'a ObjectRef,
    pub binding: &'a Binding,
    pub audiences: &'a [String],
    pub expiration_seconds: i64,
    /// When not zero, the age from which use of the token is reported as stale.
    pub warn_after_seconds: i64,
}

/// A signed token with what the issuing request reports about it.
#[derive(Clone, PartialEq, Eq)]
pub struct IssuedToken {
    pub token: String,
    /// Identifies the token in audit records, of issuance and of every use.
    pub credential_id: String,
    pub expires_at: i64,
}

#[derive(Debug, Error)]
pub enum TokenError {
    #[error("signing: {0}")]
    Sign(#[from] KeyError),
    #[error("random number generator failed")]
    Random,
    #[error("invalid signature, no keys found")]
    Signature,
    #[error("malformed service account token claims")]
    Malformed,
    #[error("token audiences {token:?} is invalid for the target audiences {requested:?}")]
    Audience {
        token: Vec<String>,
        requested: Vec<String>,
    },
    #[error("service account token has expired")]
    Expired(Box<ExpiredBearer>),
    #[error("service account token is not valid yet")]
    NotValidYet,
    #[error("service account token is issued in the future")]
    IssuedInTheFuture,
    #[error("serviceaccounts {0:?} not found")]
    ServiceAccountNotFound(String),
    #[error("{kind} UID ({actual}) does not match {claim_kind} ({claim})")]
    UidMismatch {
        kind: &'static str,
        claim_kind: &'static str,
        actual: String,
        claim: String,
    },
    #[error("service account {0}/{1} has been deleted")]
    ServiceAccountDeleted(String, String),
    #[error("service account token has been invalidated")]
    Invalidated,
    #[error("token does not match server's copy")]
    NotTheServersCopy,
    #[error("token is bound to a webhook configuration, which is not supported")]
    WebhookBound,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Claims {
    #[serde(default, deserialize_with = "audience")]
    aud: Vec<String>,
    #[serde(
        default,
        deserialize_with = "numeric_date",
        skip_serializing_if = "Option::is_none"
    )]
    exp: Option<i64>,
    #[serde(
        default,
        deserialize_with = "numeric_date",
        skip_serializing_if = "Option::is_none"
    )]
    iat: Option<i64>,
    #[serde(default)]
    iss: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    jti: String,
    #[serde(default, rename = "kubernetes.io")]
    kubernetes: Private,
    #[serde(
        default,
        deserialize_with = "numeric_date",
        skip_serializing_if = "Option::is_none"
    )]
    nbf: Option<i64>,
    #[serde(default)]
    sub: String,
}

#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
struct Private {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    namespace: String,
    #[serde(default)]
    serviceaccount: ObjectRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pod: Option<ObjectRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret: Option<ObjectRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node: Option<ObjectRef>,
    #[serde(default, skip_serializing)]
    validatingwebhookconfiguration: Option<ObjectRef>,
    #[serde(default, skip_serializing)]
    mutatingwebhookconfiguration: Option<ObjectRef>,
    #[serde(
        default,
        deserialize_with = "numeric_date",
        skip_serializing_if = "Option::is_none"
    )]
    warnafter: Option<i64>,
}

/// `aud` is a string or a list of strings.
fn audience<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Audience {
        One(String),
        Many(Vec<String>),
    }
    Ok(match Option::<Audience>::deserialize(deserializer)? {
        None => Vec::new(),
        Some(Audience::One(audience)) => vec![audience],
        Some(Audience::Many(audiences)) => audiences,
    })
}

/// Seconds since the epoch, as any JSON number.
fn numeric_date<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<i64>, D::Error> {
    let Some(seconds) = Option::<f64>::deserialize(deserializer)? else {
        return Ok(None);
    };
    std::time::Duration::try_from_secs_f64(seconds)
        .ok()
        .and_then(|date| i64::try_from(date.as_secs()).ok())
        .map(Some)
        .ok_or_else(|| serde::de::Error::custom("date out of range"))
}

fn unix(time: SystemTime) -> i64 {
    i64::try_from(time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())).unwrap_or(i64::MAX)
}

fn username(namespace: &str, name: &str) -> String {
    format!("system:serviceaccount:{namespace}:{name}")
}

/// Signs tokens with the current signing key.
pub struct TokenIssuer {
    issuer: String,
    key: Arc<PrivateKey>,
}

impl TokenIssuer {
    pub fn new(issuer: String, key: Arc<PrivateKey>) -> Self {
        Self { issuer, key }
    }

    pub fn issue(&self, spec: &TokenSpec<'_>, now: SystemTime) -> Result<IssuedToken, TokenError> {
        let now = unix(now);
        let expires_at = now.saturating_add(spec.expiration_seconds);
        let claims = self.claims(spec, now, Some(expires_at))?;
        Ok(IssuedToken {
            token: self.sign(&claims)?,
            credential_id: format!("JTI={}", claims.jti),
            expires_at,
        })
    }

    /// A token that does not expire, as kept in a token Secret: it counts for as long as
    /// what it is bound to exists. `expiration_seconds` is not looked at.
    pub fn issue_unexpiring(
        &self,
        spec: &TokenSpec<'_>,
        now: SystemTime,
    ) -> Result<String, TokenError> {
        self.sign(&self.claims(spec, unix(now), None)?)
    }

    fn sign(&self, claims: &Claims) -> Result<String, TokenError> {
        let payload = serde_json::to_vec(claims).map_err(|_| TokenError::Malformed)?;
        Ok(jwt::sign(&self.key, &payload)?)
    }

    fn claims(
        &self,
        spec: &TokenSpec<'_>,
        now: i64,
        expires_at: Option<i64>,
    ) -> Result<Claims, TokenError> {
        let (pod, secret, node) = match spec.binding {
            Binding::None => (None, None, None),
            Binding::Pod { pod, node } => (Some(pod.clone()), None, node.clone()),
            Binding::Secret(secret) => (None, Some(secret.clone()), None),
            Binding::Node(node) => (None, None, Some(node.clone())),
        };
        Ok(Claims {
            aud: spec.audiences.to_vec(),
            exp: expires_at,
            iat: Some(now),
            iss: self.issuer.clone(),
            jti: v8s_crypto::random::uuid().map_err(|_| TokenError::Random)?,
            kubernetes: Private {
                namespace: spec.namespace.to_owned(),
                serviceaccount: spec.service_account.clone(),
                pod,
                secret,
                node,
                validatingwebhookconfiguration: None,
                mutatingwebhookconfiguration: None,
                warnafter: (spec.warn_after_seconds != 0)
                    .then(|| now.saturating_add(spec.warn_after_seconds)),
            },
            nbf: Some(now),
            sub: username(spec.namespace, &spec.service_account.name),
        })
    }
}

/// The kinds of object a token is checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundKind {
    ServiceAccount,
    Pod,
    Secret,
    Node,
}

/// The part of a stored object that decides whether a token bound to it still counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveObject {
    pub uid: String,
    /// `metadata.deletionTimestamp` in seconds since the epoch.
    pub deletion_timestamp: Option<i64>,
}

/// The current state of the objects tokens refer to.
pub trait ServiceAccountLookup: Send + Sync {
    /// `namespace` is empty for nodes. `Ok(None)` when the object does not exist.
    fn get(
        &self,
        kind: BoundKind,
        namespace: &str,
        name: &str,
    ) -> Result<Option<LiveObject>, LookupError>;

    /// The token that the Secret `name` holds, empty when it holds none. `Ok(None)` when
    /// the Secret does not exist.
    fn kept_token(&self, namespace: &str, name: &str) -> Result<Option<Vec<u8>>, LookupError>;

    /// Whether what was issued at `issued` for something on `node` counts no more,
    /// because the node's identity was withdrawn since.
    fn is_withdrawn(&self, node: &str, issued: i64) -> Result<bool, LookupError>;
}

/// The outcome of a successful verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub user: UserInfo,
    /// The requested audiences the token is valid for.
    pub audiences: Vec<String>,
    /// Seconds by which the token is past its `warnafter` time.
    pub stale_seconds: Option<i64>,
}

/// Verifies tokens of one issuer against the set of accepted keys.
pub struct TokenVerifier<L> {
    issuer: String,
    keys: KeySet,
    /// The audiences of the API server itself.
    audiences: Vec<String>,
    lookup: L,
}

impl<L: ServiceAccountLookup> TokenVerifier<L> {
    pub fn new(issuer: String, keys: KeySet, audiences: Vec<String>, lookup: L) -> Self {
        Self {
            issuer,
            keys,
            audiences,
            lookup,
        }
    }

    /// `Ok(None)` when `token` is not a token of this issuer. `audiences`
    /// are the audiences the caller accepts; `None` means the API server's own.
    pub fn verify(
        &self,
        token: &str,
        audiences: Option<&[String]>,
        now: SystemTime,
    ) -> Result<Option<Verified>, TokenError> {
        let Some(unverified) = jwt::parse(token) else {
            return Ok(None);
        };
        // Read before the signature is checked, and only to tell whose token this is.
        let Ok(claims) = serde_json::from_slice::<Claims>(&unverified.payload) else {
            return Ok(None);
        };
        if claims.iss != self.issuer {
            return Ok(None);
        }
        let header = &unverified.header;
        if header
            .alg
            .parse::<v8s_crypto::alg::SignatureAlgorithm>()
            .is_err()
        {
            return Ok(None);
        }
        let key_id = header.kid.as_deref().filter(|kid| !kid.is_empty());
        self.keys
            .verify(
                &header.alg,
                key_id,
                unverified.signed,
                &unverified.signature,
            )
            .map_err(|_| TokenError::Signature)?;

        let token_audiences = if claims.aud.is_empty() {
            legacy_token::note_presented(&claims.sub);
            &self.audiences
        } else {
            &claims.aud
        };
        let requested = audiences.unwrap_or(&self.audiences);
        let matched: Vec<String> = token_audiences
            .iter()
            .filter(|a| requested.contains(a))
            .cloned()
            .collect();
        if matched.is_empty() && !self.audiences.is_empty() {
            return Err(TokenError::Audience {
                token: token_audiences.clone(),
                requested: requested.to_vec(),
            });
        }
        let now = unix(now);
        let (user, stale_seconds) = self.validate(&claims, token, now)?;
        Ok(Some(Verified {
            user,
            audiences: matched,
            stale_seconds,
        }))
    }

    fn validate(
        &self,
        claims: &Claims,
        token: &str,
        now: i64,
    ) -> Result<(UserInfo, Option<i64>), TokenError> {
        if let Some(exp) = claims.exp.filter(|exp| now - LEEWAY > *exp) {
            EXPIRED.get().inc();
            let private = &claims.kubernetes;
            return Err(TokenError::Expired(Box::new(ExpiredBearer {
                namespace: private.namespace.clone(),
                service_account: private.serviceaccount.name.clone(),
                pod: private.pod.as_ref().map(|pod| pod.name.clone()),
                seconds_ago: now - exp,
            })));
        }
        if claims.nbf.is_some_and(|nbf| now + LEEWAY < nbf) {
            return Err(TokenError::NotValidYet);
        }
        if claims.iat.is_some_and(|iat| now + LEEWAY < iat) {
            return Err(TokenError::IssuedInTheFuture);
        }
        let private = &claims.kubernetes;
        if private.validatingwebhookconfiguration.is_some()
            || private.mutatingwebhookconfiguration.is_some()
        {
            return Err(TokenError::WebhookBound);
        }
        let namespace = private.namespace.as_str();
        let account = &private.serviceaccount;
        // Only a token kept in a Secret has no end of its own.
        let kept_in = private.secret.as_ref().filter(|_| claims.exp.is_none());
        let deleted = |object: &LiveObject| {
            object
                .deletion_timestamp
                .is_some_and(|at| kept_in.is_some() || at < now - LEEWAY)
        };

        let live = self
            .lookup
            .get(BoundKind::ServiceAccount, namespace, &account.name)
            .map_err(|_| TokenError::ServiceAccountNotFound(account.name.clone()))?
            .ok_or_else(|| TokenError::ServiceAccountNotFound(account.name.clone()))?;
        if live.uid != account.uid {
            return Err(TokenError::UidMismatch {
                kind: "service account",
                claim_kind: "claim",
                actual: live.uid,
                claim: account.uid.clone(),
            });
        }
        if deleted(&live) {
            return Err(TokenError::ServiceAccountDeleted(
                namespace.to_owned(),
                account.name.clone(),
            ));
        }

        // A bound object that is gone, replaced or being deleted invalidates the token.
        let bound = |kind: BoundKind,
                     namespace: &str,
                     reference: &ObjectRef,
                     name: &'static str,
                     claim_kind: &'static str|
         -> Result<(), TokenError> {
            let live = self
                .lookup
                .get(kind, namespace, &reference.name)
                .ok()
                .flatten()
                .ok_or(TokenError::Invalidated)?;
            if live.uid != reference.uid {
                return Err(TokenError::UidMismatch {
                    kind: name,
                    claim_kind,
                    actual: live.uid,
                    claim: reference.uid.clone(),
                });
            }
            if deleted(&live) {
                Err(TokenError::Invalidated)
            } else {
                Ok(())
            }
        };
        let mut extra = BTreeMap::new();
        let mut put = |key: &str, value: &str| extra.insert(key.to_owned(), vec![value.to_owned()]);
        if let Some(secret) = &private.secret {
            bound(
                BoundKind::Secret,
                namespace,
                secret,
                "secret",
                "service account secret ref claim",
            )?;
        }
        if let Some(secret) = kept_in {
            legacy_token::check(&self.lookup, token, namespace, &secret.name)?;
        }
        if let Some(pod) = &private.pod {
            bound(
                BoundKind::Pod,
                namespace,
                pod,
                "pod",
                "service account pod ref claim",
            )?;
            if !pod.name.is_empty() && !pod.uid.is_empty() {
                put(POD_NAME_KEY, &pod.name);
                put(POD_UID_KEY, &pod.uid);
            }
        }
        if let Some(node) = &private.node {
            let issued = claims.iat.unwrap_or(i64::MIN);
            if !node.name.is_empty() && self.lookup.is_withdrawn(&node.name, issued).unwrap_or(true)
            {
                return Err(TokenError::Invalidated);
            }
            // The node of a pod-bound token is only reported; the pod is what binds.
            if private.pod.is_none() {
                bound(
                    BoundKind::Node,
                    "",
                    node,
                    "node",
                    "service account node ref claim",
                )?;
            }
            if !node.name.is_empty() {
                put(NODE_NAME_KEY, &node.name);
                if !node.uid.is_empty() {
                    put(NODE_UID_KEY, &node.uid);
                }
            }
        }
        if !claims.jti.is_empty() {
            put(CREDENTIAL_ID_KEY, &format!("JTI={}", claims.jti));
        }
        let stale_seconds = private
            .warnafter
            .filter(|at| *at != 0)
            .and_then(|at| note_projected(&claims.sub, at, now));
        let user = UserInfo {
            name: username(namespace, &account.name),
            uid: account.uid.clone(),
            groups: vec![
                "system:serviceaccounts".to_owned(),
                format!("system:serviceaccounts:{namespace}"),
            ],
            extra,
        };
        Ok((user, stale_seconds))
    }
}

impl<L: ServiceAccountLookup> TokenAuthenticator for TokenVerifier<L> {
    fn authenticate_token(
        &self,
        token: &str,
        now: SystemTime,
    ) -> Result<Option<UserInfo>, AuthnError> {
        Ok(self.verify(token, None, now)?.map(|verified| verified.user))
    }

    fn authenticate_for(
        &self,
        token: &str,
        audiences: &[String],
        now: SystemTime,
    ) -> Option<Result<Option<Reviewed>, AuthnError>> {
        let verified = self.verify(token, Some(audiences), now);
        Some(match verified {
            Ok(verified) => Ok(verified.map(|verified| (verified.user, verified.audiences))),
            Err(error) => Err(error.into()),
        })
    }

    fn is_meant(&self, token: &str) -> bool {
        jwt::unverified_issuer(token).as_deref() == Some(&*self.issuer)
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum OpenIdMetadataError {
    #[error("issuer must be an https URL without query or fragment")]
    Issuer,
    #[error("JWKS URI must be an https URL")]
    JwksUri,
    #[error("no keys to publish")]
    NoKeys,
    #[error("rendering: {0}")]
    Render(String),
    #[error("a key of type {0} has no JSON Web Key form")]
    Unpublishable(v8s_crypto::alg::KeyType),
}

#[derive(Serialize)]
struct Configuration<'a> {
    issuer: &'a str,
    jwks_uri: &'a str,
    response_types_supported: [&'static str; 1],
    subject_types_supported: [&'static str; 1],
    id_token_signing_alg_values_supported: Vec<&'static str>,
}

#[derive(Serialize)]
struct KeySetDocument {
    keys: Vec<PublishedKey>,
}

/// A public key as a JSON Web Key (RFC 7517).
#[derive(Default, Serialize)]
struct PublishedKey {
    #[serde(rename = "use")]
    usage: &'static str,
    kty: &'static str,
    kid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    crv: Option<&'static str>,
    alg: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    x: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    y: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    n: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    e: Option<String>,
}

/// The discovery documents of the service account issuer, rendered once.
#[derive(Debug, Clone)]
pub struct OpenIdMetadata {
    configuration: Bytes,
    jwks: Bytes,
}

impl OpenIdMetadata {
    /// Publishes every key in `keys`: the signing key and those still accepted.
    pub fn new(issuer: &str, jwks_uri: &str, keys: &KeySet) -> Result<Self, OpenIdMetadataError> {
        let https = |url: &str| {
            url.strip_prefix("https://")
                .is_some_and(|rest| !rest.is_empty())
        };
        if !https(issuer) || issuer.contains(['?', '#']) {
            return Err(OpenIdMetadataError::Issuer);
        }
        if !https(jwks_uri) {
            return Err(OpenIdMetadataError::JwksUri);
        }
        let encode = |bytes: &[u8]| Some(URL_SAFE_NO_PAD.encode(bytes));
        let mut published = Vec::new();
        let mut algorithms = Vec::new();
        for key in keys.iter() {
            let alg = key.key_type().signature_algorithm().id();
            let jwk = key
                .jwk()
                .ok_or(OpenIdMetadataError::Unpublishable(key.key_type()))?;
            let base = PublishedKey {
                usage: "sig",
                kid: key.id(),
                alg,
                ..PublishedKey::default()
            };
            published.push(match jwk {
                Jwk::Ec { crv, x, y } => PublishedKey {
                    kty: "EC",
                    crv: Some(crv),
                    x: encode(x),
                    y: encode(y),
                    ..base
                },
                Jwk::Okp { crv, x } => PublishedKey {
                    kty: "OKP",
                    crv: Some(crv),
                    x: encode(x),
                    ..base
                },
                Jwk::Rsa { n, e } => PublishedKey {
                    kty: "RSA",
                    n: encode(n),
                    e: encode(e),
                    ..base
                },
            });
            algorithms.push(alg);
        }
        if published.is_empty() {
            return Err(OpenIdMetadataError::NoKeys);
        }
        algorithms.sort_unstable();
        algorithms.dedup();
        let configuration = Configuration {
            issuer,
            jwks_uri,
            response_types_supported: ["id_token"],
            subject_types_supported: ["public"],
            id_token_signing_alg_values_supported: algorithms,
        };
        let unrenderable =
            |error: serde_json::Error| OpenIdMetadataError::Render(error.to_string());
        Ok(Self {
            configuration: serde_json::to_vec(&configuration)
                .map_err(unrenderable)?
                .into(),
            jwks: serde_json::to_vec(&KeySetDocument { keys: published })
                .map_err(unrenderable)?
                .into(),
        })
    }

    /// The body of [`OPENID_CONFIGURATION_PATH`], `application/json`.
    pub fn configuration(&self) -> Bytes {
        self.configuration.clone()
    }

    /// The body of [`JWKS_PATH`], [`JWKS_CONTENT_TYPE`].
    pub fn jwks(&self) -> Bytes {
        self.jwks.clone()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::Duration;

    use v8s_crypto::alg::KeyType;

    use super::*;

    const ISSUER: &str = "https://kubernetes.default.svc.cluster.local";
    const NOW: i64 = 1_514_764_800;

    #[derive(Default)]
    struct Objects(HashMap<(&'static str, String, String), LiveObject>);

    impl Objects {
        fn with(
            mut self,
            kind: BoundKind,
            namespace: &str,
            name: &str,
            uid: &str,
            deleted: Option<i64>,
        ) -> Self {
            let object = LiveObject {
                uid: uid.to_owned(),
                deletion_timestamp: deleted,
            };
            self.0
                .insert((label(kind), namespace.to_owned(), name.to_owned()), object);
            self
        }
    }

    fn label(kind: BoundKind) -> &'static str {
        match kind {
            BoundKind::ServiceAccount => "sa",
            BoundKind::Pod => "pod",
            BoundKind::Secret => "secret",
            BoundKind::Node => "node",
        }
    }

    impl ServiceAccountLookup for Objects {
        fn get(
            &self,
            kind: BoundKind,
            namespace: &str,
            name: &str,
        ) -> Result<Option<LiveObject>, LookupError> {
            Ok(self
                .0
                .get(&(label(kind), namespace.to_owned(), name.to_owned()))
                .cloned())
        }

        fn kept_token(
            &self,
            _namespace: &str,
            _name: &str,
        ) -> Result<Option<Vec<u8>>, LookupError> {
            Ok(None)
        }

        fn is_withdrawn(&self, node: &str, issued: i64) -> Result<bool, LookupError> {
            Ok(node == "stolen" || (node == "replaced" && issued <= NOW))
        }
    }

    fn at(seconds: i64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(u64::try_from(seconds).unwrap())
    }

    fn reference(name: &str, uid: &str) -> ObjectRef {
        ObjectRef {
            name: name.to_owned(),
            uid: uid.to_owned(),
        }
    }

    fn account() -> Objects {
        Objects::default().with(BoundKind::ServiceAccount, "ns", "saname", "sauid", None)
    }

    struct Fixture {
        key: Arc<PrivateKey>,
        issuer: TokenIssuer,
    }

    impl Fixture {
        fn new() -> Self {
            let key = Arc::new(PrivateKey::generate(KeyType::DEFAULT).unwrap());
            Self {
                issuer: TokenIssuer::new(ISSUER.to_owned(), key.clone()),
                key,
            }
        }

        fn token(&self, binding: &Binding, audiences: &[&str], warn_after: i64) -> String {
            let audiences: Vec<String> = audiences.iter().map(|a| (*a).to_owned()).collect();
            let spec = TokenSpec {
                namespace: "ns",
                service_account: &reference("saname", "sauid"),
                binding,
                audiences: &audiences,
                expiration_seconds: 3600,
                warn_after_seconds: warn_after,
            };
            self.issuer.issue(&spec, at(NOW)).unwrap().token
        }

        fn verifier(&self, objects: Objects) -> TokenVerifier<Objects> {
            let keys = KeySet::new([self.key.public_key().clone()]);
            TokenVerifier::new(ISSUER.to_owned(), keys, vec!["api".to_owned()], objects)
        }

        /// A token of this issuer with arbitrary claims.
        fn forge(&self, claims: &serde_json::Value) -> String {
            jwt::sign(&self.key, claims.to_string().as_bytes()).unwrap()
        }
    }

    fn payload(token: &str) -> serde_json::Value {
        serde_json::from_slice(&jwt::parse(token).unwrap().payload).unwrap()
    }

    #[test]
    fn issued_claims() {
        let fixture = Fixture::new();
        let pod = Binding::Pod {
            pod: reference("mypod", "mypod-uid"),
            node: Some(reference("mynode", "mynode-uid")),
        };
        let spec = TokenSpec {
            namespace: "myns",
            service_account: &reference("mysvcacct", "mysvcacct-uid"),
            binding: &pod,
            audiences: &["1".to_owned(), "2".to_owned()],
            expiration_seconds: 100,
            warn_after_seconds: 60,
        };
        let issued = fixture.issuer.issue(&spec, at(NOW)).unwrap();
        let claims = payload(&issued.token);
        let jti = claims["jti"].as_str().unwrap().to_owned();
        assert_eq!(
            claims,
            serde_json::json!({
                "aud": ["1", "2"],
                "exp": NOW + 100,
                "iat": NOW,
                "iss": ISSUER,
                "jti": jti,
                "kubernetes.io": {
                    "namespace": "myns",
                    "serviceaccount": {"name": "mysvcacct", "uid": "mysvcacct-uid"},
                    "pod": {"name": "mypod", "uid": "mypod-uid"},
                    "node": {"name": "mynode", "uid": "mynode-uid"},
                    "warnafter": NOW + 60,
                },
                "nbf": NOW,
                "sub": "system:serviceaccount:myns:mysvcacct",
            })
        );
        assert_eq!(issued.credential_id, format!("JTI={jti}"));
        assert_eq!(issued.expires_at, NOW + 100);
        // A version 4 UUID, different every time.
        assert_eq!((jti.len(), &jti[14..15]), (36, "4"));
        assert_ne!(
            fixture.issuer.issue(&spec, at(NOW)).unwrap().credential_id,
            issued.credential_id
        );

        let private = |binding: &Binding| {
            let spec = TokenSpec {
                binding,
                warn_after_seconds: 0,
                ..spec.clone()
            };
            let token = fixture.issuer.issue(&spec, at(NOW)).unwrap().token;
            let payload = String::from_utf8(jwt::parse(&token).unwrap().payload).unwrap();
            let (_, rest) = payload.split_once(r#""kubernetes.io":"#).unwrap();
            rest.split_once(r#","nbf""#).unwrap().0.to_owned()
        };
        let account =
            r#""namespace":"myns","serviceaccount":{"name":"mysvcacct","uid":"mysvcacct-uid"}"#;
        assert_eq!(private(&Binding::None), format!("{{{account}}}"));
        assert_eq!(
            private(&Binding::Secret(reference("mysecret", "mysecret-uid"))),
            format!(r#"{{{account},"secret":{{"name":"mysecret","uid":"mysecret-uid"}}}}"#)
        );
        assert_eq!(
            private(&Binding::Node(reference("mynode", "mynode-uid"))),
            format!(r#"{{{account},"node":{{"name":"mynode","uid":"mynode-uid"}}}}"#)
        );
        assert_eq!(
            private(&Binding::Pod {
                pod: reference("mypod", "mypod-uid"),
                node: None
            }),
            format!(r#"{{{account},"pod":{{"name":"mypod","uid":"mypod-uid"}}}}"#)
        );
    }

    #[test]
    fn verified_token_names_the_service_account() {
        let fixture = Fixture::new();
        let binding = Binding::Pod {
            pod: reference("podname", "poduid"),
            node: Some(reference("nodename", "nodeuid")),
        };
        let token = fixture.token(&binding, &["api"], 0);
        let objects = account().with(BoundKind::Pod, "ns", "podname", "poduid", None);
        let verified = fixture
            .verifier(objects)
            .verify(&token, None, at(NOW + 5))
            .unwrap()
            .unwrap();
        assert_eq!(verified.user.name, "system:serviceaccount:ns:saname");
        assert_eq!(verified.user.uid, "sauid");
        assert_eq!(
            verified.user.groups,
            ["system:serviceaccounts", "system:serviceaccounts:ns"]
        );
        let extra = &verified.user.extra;
        assert_eq!(extra[POD_NAME_KEY], ["podname"]);
        assert_eq!(extra[POD_UID_KEY], ["poduid"]);
        assert_eq!(extra[NODE_NAME_KEY], ["nodename"]);
        assert_eq!(extra[NODE_UID_KEY], ["nodeuid"]);
        assert!(extra[CREDENTIAL_ID_KEY][0].starts_with("JTI="));
        assert_eq!(verified.audiences, ["api"]);
        assert_eq!(verified.stale_seconds, None);
    }

    #[test]
    fn tokens_of_pods_on_a_withdrawn_node_count_no_more() {
        let fixture = Fixture::new();
        for (node, valid) in [("honest", true), ("stolen", false), ("replaced", false)] {
            let binding = Binding::Pod {
                pod: reference("podname", "poduid"),
                node: Some(reference(node, "nodeuid")),
            };
            let token = fixture.token(&binding, &["api"], 0);
            let objects = account().with(BoundKind::Pod, "ns", "podname", "poduid", None);
            let result = fixture.verifier(objects).verify(&token, None, at(NOW + 5));
            assert_eq!(result.is_ok(), valid, "{node}");
        }
    }

    #[test]
    fn claims_are_checked_against_live_objects() {
        let fixture = Fixture::new();
        let none = Binding::None;
        let secret = Binding::Secret(reference("secretname", "secretuid"));
        let pod = Binding::Pod {
            pod: reference("podname", "poduid"),
            node: None,
        };
        let node = Binding::Node(reference("nodename", "nodeuid"));
        let cases: Vec<(&str, Objects, &Binding, &str)> = vec![
            ("good", account(), &none, ""),
            (
                "missing serviceaccount",
                Objects::default(),
                &none,
                r#"serviceaccounts "saname" not found"#,
            ),
            (
                "missing secret",
                account(),
                &secret,
                "service account token has been invalidated",
            ),
            (
                "missing pod",
                account(),
                &pod,
                "service account token has been invalidated",
            ),
            (
                "missing node",
                account(),
                &node,
                "service account token has been invalidated",
            ),
            (
                "different uid serviceaccount",
                Objects::default().with(
                    BoundKind::ServiceAccount,
                    "ns",
                    "saname",
                    "sauidnew",
                    None,
                ),
                &none,
                "service account UID (sauidnew) does not match claim (sauid)",
            ),
            (
                "different uid secret",
                account().with(BoundKind::Secret, "ns", "secretname", "secretuidnew", None),
                &secret,
                "secret UID (secretuidnew) does not match service account secret ref claim (secretuid)",
            ),
            (
                "different uid pod",
                account().with(BoundKind::Pod, "ns", "podname", "poduidnew", None),
                &pod,
                "pod UID (poduidnew) does not match service account pod ref claim (poduid)",
            ),
            (
                "different uid node",
                account().with(BoundKind::Node, "", "nodename", "nodeuidnew", None),
                &node,
                "node UID (nodeuidnew) does not match service account node ref claim (nodeuid)",
            ),
            (
                "good secret",
                account().with(BoundKind::Secret, "ns", "secretname", "secretuid", None),
                &secret,
                "",
            ),
            (
                "good node",
                account().with(BoundKind::Node, "", "nodename", "nodeuid", None),
                &node,
                "",
            ),
        ];
        for (name, objects, binding, expected) in cases {
            let token = fixture.token(binding, &["api"], 0);
            let result = fixture.verifier(objects).verify(&token, None, at(NOW));
            let message = result
                .map(|v| v.map(|_| ()))
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            assert_eq!(message, expected, "{name}");
        }
    }

    #[test]
    fn deletion_counts_after_the_leeway() {
        let fixture = Fixture::new();
        // deletion time, still valid
        let times = [
            (None, true),
            (Some(NOW), true),
            (Some(NOW - 1), true),
            (Some(NOW + 1), true),
            (Some(NOW - 60), true),
            (Some(NOW - 61), false),
        ];
        for (deleted, valid) in times {
            let cases: [(Binding, Objects, &str); 4] = [
                (
                    Binding::None,
                    Objects::default().with(
                        BoundKind::ServiceAccount,
                        "ns",
                        "saname",
                        "sauid",
                        deleted,
                    ),
                    "service account ns/saname has been deleted",
                ),
                (
                    Binding::Secret(reference("secretname", "secretuid")),
                    account().with(BoundKind::Secret, "ns", "secretname", "secretuid", deleted),
                    "service account token has been invalidated",
                ),
                (
                    Binding::Pod {
                        pod: reference("podname", "poduid"),
                        node: None,
                    },
                    account().with(BoundKind::Pod, "ns", "podname", "poduid", deleted),
                    "service account token has been invalidated",
                ),
                (
                    Binding::Node(reference("nodename", "nodeuid")),
                    account().with(BoundKind::Node, "", "nodename", "nodeuid", deleted),
                    "service account token has been invalidated",
                ),
            ];
            for (binding, objects, message) in cases {
                let token = fixture.token(&binding, &["api"], 0);
                let result = fixture.verifier(objects).verify(&token, None, at(NOW));
                match result {
                    Ok(verified) => assert!(valid && verified.is_some(), "{binding:?} {deleted:?}"),
                    Err(error) => assert!(
                        !valid && error.to_string() == message,
                        "{binding:?} {deleted:?}: {error}"
                    ),
                }
            }
        }
    }

    #[test]
    fn a_token_kept_in_a_secret_ends_with_the_deletion_of_what_it_is_bound_to() {
        let fixture = Fixture::new();
        let binding = Binding::Secret(reference("secretname", "secretuid"));
        let spec = TokenSpec {
            namespace: "ns",
            service_account: &reference("saname", "sauid"),
            binding: &binding,
            audiences: &[],
            expiration_seconds: 0,
            warn_after_seconds: 0,
        };
        let token = fixture.issuer.issue_unexpiring(&spec, at(NOW)).unwrap();
        let refusal = |account_deleted: Option<i64>, secret_deleted: Option<i64>| {
            let objects = Objects::default()
                .with(
                    BoundKind::ServiceAccount,
                    "ns",
                    "saname",
                    "sauid",
                    account_deleted,
                )
                .with(
                    BoundKind::Secret,
                    "ns",
                    "secretname",
                    "secretuid",
                    secret_deleted,
                );
            fixture
                .verifier(objects)
                .verify(&token, None, at(NOW))
                .map(|_| ())
                .unwrap_err()
        };
        assert!(matches!(
            refusal(Some(NOW), None),
            TokenError::ServiceAccountDeleted(..)
        ));
        assert!(matches!(refusal(None, Some(NOW)), TokenError::Invalidated));
    }

    #[test]
    fn an_expired_token_names_its_bearer_and_is_counted() {
        let fixture = Fixture::new();
        let binding = Binding::Pod {
            pod: reference("podname", "poduid"),
            node: None,
        };
        let token = fixture.token(&binding, &["api"], 0);
        let before = EXPIRED.get().get();
        let refused = fixture
            .verifier(account())
            .verify(&token, None, at(NOW + 3600 + 90))
            .unwrap_err();
        assert_eq!(refused.to_string(), "service account token has expired");
        let TokenError::Expired(bearer) = refused else {
            panic!("refused for something else than its age");
        };
        assert_eq!(
            *bearer,
            ExpiredBearer {
                namespace: "ns".to_owned(),
                service_account: "saname".to_owned(),
                pod: Some("podname".to_owned()),
                seconds_ago: 90,
            }
        );
        assert!(EXPIRED.get().get() > before);
        let rendered = v8s_metrics::render(v8s_metrics::Format::Text, &[&METRICS]);
        assert!(
            rendered.contains("serviceaccount_expired_tokens_total"),
            "{rendered}"
        );
        assert!(!format!("{bearer:?}{rendered}").contains(&token));
    }

    #[test]
    fn time_claims() {
        let fixture = Fixture::new();
        let token = fixture.token(&Binding::None, &["api"], 0);
        let verify = |now| {
            fixture
                .verifier(account())
                .verify(&token, None, at(now))
                .map(|v| v.is_some())
        };
        assert!(verify(NOW + 3600 + 60).unwrap());
        assert!(matches!(
            verify(NOW + 3600 + 61),
            Err(TokenError::Expired(_))
        ));
        assert!(verify(NOW - 60).unwrap());
        assert!(matches!(verify(NOW - 61), Err(TokenError::NotValidYet)));

        let claims = |extra: serde_json::Value| {
            let mut claims = serde_json::json!({
                "iss": ISSUER,
                "aud": "api",
                "kubernetes.io": {"namespace": "ns", "serviceaccount": {"name": "saname", "uid": "sauid"}},
            });
            claims
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            fixture
                .verifier(account())
                .verify(&fixture.forge(&claims), None, at(NOW))
                .map(|v| v.is_some())
        };
        // Without time claims a token does not expire; dates may be fractional.
        assert!(claims(serde_json::json!({})).unwrap());
        assert!(claims(serde_json::json!({"exp": 1_514_764_799.5})).unwrap());
        assert!(matches!(
            claims(serde_json::json!({"exp": NOW - 61})),
            Err(TokenError::Expired(_))
        ));
        assert!(matches!(
            claims(serde_json::json!({"iat": NOW + 61})),
            Err(TokenError::IssuedInTheFuture)
        ));
        assert!(!claims(serde_json::json!({"exp": "tomorrow"})).unwrap());
    }

    #[test]
    fn stale_tokens_are_reported() {
        let fixture = Fixture::new();
        let token = fixture.token(&Binding::None, &["api"], 100);
        let verify = |now| {
            fixture
                .verifier(account())
                .verify(&token, None, at(now))
                .unwrap()
                .unwrap()
                .stale_seconds
        };
        assert_eq!(verify(NOW + 100), None);
        assert_eq!(verify(NOW + 130), Some(30));
    }

    #[tokio::test]
    async fn uses_of_projected_tokens_are_counted_and_late_ones_audited() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier(account());
        let token = fixture.token(&Binding::None, &["api"], 100);
        let used = |now| {
            verifier.verify(&token, None, at(now)).unwrap();
            remarks::annotations()
        };
        let counted = || (VALID.get().get(), STALE.get().get());
        let before = counted();
        let (annotations, _) = remarks::collect(async { used(NOW + 100) }).await;
        assert!(annotations.is_empty());
        let between = counted();
        assert!(between.0 > before.0);
        let (annotations, _) = remarks::collect(async { used(NOW + 130) }).await;
        assert_eq!(annotations.len(), 1);
        assert_eq!(
            annotations["authentication.k8s.io/stale-token"],
            "subject: system:serviceaccount:ns:saname, seconds after warning threshold: 30"
        );
        assert!(counted().1 > between.1);
    }

    #[test]
    fn audiences() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier(account());
        let requested = |audiences: &[&str]| {
            audiences
                .iter()
                .map(|a| (*a).to_owned())
                .collect::<Vec<_>>()
        };

        let token = fixture.token(&Binding::None, &["vault", "api"], 0);
        assert_eq!(
            verifier
                .verify(&token, None, at(NOW))
                .unwrap()
                .unwrap()
                .audiences,
            ["api"]
        );
        let vault = requested(&["vault", "other"]);
        assert_eq!(
            verifier
                .verify(&token, Some(&vault), at(NOW))
                .unwrap()
                .unwrap()
                .audiences,
            ["vault"]
        );

        let foreign = fixture.token(&Binding::None, &["vault"], 0);
        let error = verifier.verify(&foreign, None, at(NOW)).unwrap_err();
        assert_eq!(
            error.to_string(),
            r#"token audiences ["vault"] is invalid for the target audiences ["api"]"#
        );
        // A token without audience is one for the API server.
        let legacy = fixture.token(&Binding::None, &[], 0);
        assert_eq!(
            verifier
                .verify(&legacy, None, at(NOW))
                .unwrap()
                .unwrap()
                .audiences,
            ["api"]
        );
        assert!(verifier.verify(&legacy, Some(&vault), at(NOW)).is_err());
    }

    #[test]
    fn tokens_that_name_this_issuer_are_meant_for_it() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier(account());
        for (issuer, meant) in [(ISSUER, true), ("https://other", false)] {
            let token = fixture.forge(&serde_json::json!({"iss": issuer, "exp": 1}));
            assert_eq!(verifier.is_meant(&token), meant, "{issuer}");
        }
        assert!(!verifier.is_meant("opaque"));
    }

    #[test]
    fn foreign_and_forged_tokens() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier(account());
        let token = fixture.token(&Binding::None, &["api"], 0);

        // Not tokens of this issuer: left to other authenticators.
        let other_issuer = TokenIssuer::new("https://other".to_owned(), fixture.key.clone());
        let spec = TokenSpec {
            namespace: "ns",
            service_account: &reference("saname", "sauid"),
            binding: &Binding::None,
            audiences: &["api".to_owned()],
            expiration_seconds: 60,
            warn_after_seconds: 0,
        };
        let foreign = other_issuer.issue(&spec, at(NOW)).unwrap().token;
        for not_ours in [
            foreign.as_str(),
            "",
            "abcdef.0123456789abcdef",
            "a.b.c",
            "{}",
        ] {
            assert!(
                verifier.verify(not_ours, None, at(NOW)).unwrap().is_none(),
                "{not_ours}"
            );
        }

        // Signed by a key that is not accepted.
        let stranger = Fixture::new();
        let forged = stranger.token(&Binding::None, &["api"], 0);
        assert!(matches!(
            verifier.verify(&forged, None, at(NOW)),
            Err(TokenError::Signature)
        ));

        // Tampered payload under the original signature.
        let (rest, signature) = token.rsplit_once('.').unwrap();
        let (header, _) = rest.split_once('.').unwrap();
        let mut claims = payload(&token);
        claims["kubernetes.io"]["serviceaccount"]["name"] = "admin".into();
        let tampered = format!(
            "{header}.{}.{signature}",
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        assert!(matches!(
            verifier.verify(&tampered, None, at(NOW)),
            Err(TokenError::Signature)
        ));

        // An algorithm the key does not belong to, an unknown one, and none.
        let own = KeyType::DEFAULT.signature_algorithm().id();
        let others = v8s_crypto::alg::SignatureAlgorithm::ALL
            .iter()
            .map(|alg| alg.id())
            .filter(|id| *id != own);
        for alg in others.chain(["HS256", "none"]) {
            let forged_header = URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"{alg}"}}"#));
            let (_, body) = rest.split_once('.').unwrap();
            let result = verifier.verify(
                &format!("{forged_header}.{body}.{signature}"),
                None,
                at(NOW),
            );
            assert!(!matches!(result, Ok(Some(_))), "{alg}");
        }
        let unsigned = format!("{rest}.");
        assert!(matches!(
            verifier.verify(&unsigned, None, at(NOW)),
            Err(TokenError::Signature)
        ));

        // Webhook-bound tokens are not accepted.
        let webhook = fixture.forge(&serde_json::json!({
            "iss": ISSUER, "aud": ["api"],
            "kubernetes.io": {
                "namespace": "ns",
                "serviceaccount": {"name": "saname", "uid": "sauid"},
                "validatingwebhookconfiguration": {"name": "vwc", "uid": "vwc-uid"},
            },
        }));
        assert!(matches!(
            verifier.verify(&webhook, None, at(NOW)),
            Err(TokenError::WebhookBound)
        ));
    }

    #[test]
    fn rotation_keeps_old_tokens_valid_and_key_ids_select_keys() {
        let old = Fixture::new();
        let new = Fixture::new();
        let keys = KeySet::new([new.key.public_key().clone(), old.key.public_key().clone()]);
        let verifier =
            TokenVerifier::new(ISSUER.to_owned(), keys, vec!["api".to_owned()], account());
        for fixture in [&old, &new] {
            let token = fixture.token(&Binding::None, &["api"], 0);
            assert!(verifier.verify(&token, None, at(NOW)).unwrap().is_some());
        }
        // A key id that names no accepted key fails even if a key would verify.
        let token = old.token(&Binding::None, &["api"], 0);
        let (rest, signature) = token.rsplit_once('.').unwrap();
        let (_, body) = rest.split_once('.').unwrap();
        let alg = KeyType::DEFAULT.signature_algorithm().id();
        let header = URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"{alg}","kid":"unknown"}}"#));
        let result = verifier.verify(&format!("{header}.{body}.{signature}"), None, at(NOW));
        assert!(matches!(result, Err(TokenError::Signature)));
    }

    #[test]
    fn bearer_authentication_uses_the_api_audiences() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier(account());
        let token = fixture.token(&Binding::None, &["api"], 0);
        let user = verifier
            .authenticate_token(&token, at(NOW))
            .unwrap()
            .unwrap();
        assert_eq!(user.name, "system:serviceaccount:ns:saname");
        let foreign = fixture.token(&Binding::None, &["vault"], 0);
        assert!(matches!(
            verifier.authenticate_token(&foreign, at(NOW)),
            Err(AuthnError::Token(TokenError::Audience { .. }))
        ));
        assert!(
            verifier
                .authenticate_token("abcdef.0123456789abcdef", at(NOW))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn discovery_documents() {
        let first = PrivateKey::generate(KeyType::DEFAULT).unwrap();
        let second = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
        let keys = KeySet::new([first.public_key().clone(), second.public_key().clone()]);
        let jwks_uri = "https://10.0.0.1:6443/openid/v1/jwks";
        let metadata = OpenIdMetadata::new(ISSUER, jwks_uri, &keys).unwrap();

        let algorithms: Vec<&str> = {
            let mut ids = vec![
                first.key_type().signature_algorithm().id(),
                second.key_type().signature_algorithm().id(),
            ];
            ids.sort_unstable();
            ids
        };
        assert_eq!(
            String::from_utf8(metadata.configuration().to_vec()).unwrap(),
            format!(
                r#"{{"issuer":"{ISSUER}","jwks_uri":"{jwks_uri}","response_types_supported":["id_token"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":{}}}"#,
                serde_json::to_string(&algorithms).unwrap()
            )
        );
        let jwks: serde_json::Value = serde_json::from_slice(&metadata.jwks()).unwrap();
        let published = jwks["keys"].as_array().unwrap();
        assert_eq!(published.len(), 2);
        for (jwk, key) in published.iter().zip([&first, &second]) {
            assert_eq!(jwk["use"], "sig");
            assert_eq!(jwk["kty"], "EC");
            assert_eq!(jwk["kid"], key.public_key().id());
            assert_eq!(jwk["alg"], key.key_type().signature_algorithm().id());
            let Some(Jwk::Ec { crv, x, y }) = key.public_key().jwk() else {
                panic!("an EC key");
            };
            assert_eq!(jwk["crv"], crv);
            assert_eq!(jwk["x"], URL_SAFE_NO_PAD.encode(x));
            assert_eq!(jwk["y"], URL_SAFE_NO_PAD.encode(y));
            assert!(jwk.get("d").is_none());
        }

        assert_eq!(
            OpenIdMetadata::new("http://x", jwks_uri, &keys).unwrap_err(),
            OpenIdMetadataError::Issuer
        );
        assert_eq!(
            OpenIdMetadata::new("https://x?y", jwks_uri, &keys).unwrap_err(),
            OpenIdMetadataError::Issuer
        );
        assert_eq!(
            OpenIdMetadata::new(ISSUER, "http://x/jwks", &keys).unwrap_err(),
            OpenIdMetadataError::JwksUri
        );
        assert_eq!(
            OpenIdMetadata::new(ISSUER, jwks_uri, &KeySet::default()).unwrap_err(),
            OpenIdMetadataError::NoKeys
        );
    }
}
