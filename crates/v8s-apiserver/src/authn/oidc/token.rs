//! What a JSON Web Token has to be before its claims count: issued by the issuer, for one
//! of the audiences, valid now and signed with an allowed algorithm by a key of the
//! issuer that is for that algorithm.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};
use v8s_crypto::alg::TokenAlgorithm;

use super::super::jwt::{self, Unverified};

/// How far `nbf` may lie ahead of the clock here. `exp` gets no such allowance.
const NOT_BEFORE_LEEWAY: Duration = Duration::from_secs(5 * 60);

pub(super) type Claims = Map<String, Value>;

/// The URL of an issuer by the name a token gives it.
pub(super) fn issuer(name: &str) -> &str {
    match name {
        // What Google's issuer calls itself in some of its tokens.
        "accounts.google.com" => "https://accounts.google.com",
        name => name,
    }
}

/// A token taken apart, with nothing verified but its form.
pub(super) struct Candidate<'a> {
    pub token: Unverified<'a>,
    pub claims: Claims,
}

impl<'a> Candidate<'a> {
    pub fn parse(token: &'a str) -> Option<Self> {
        let token = jwt::parse(token)?;
        let claims = serde_json::from_slice(&token.payload).ok()?;
        Some(Self { token, claims })
    }

    pub fn issuer(&self) -> Option<&str> {
        self.claims.get("iss").and_then(Value::as_str).map(issuer)
    }
}

/// What the tokens of one issuer have to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Requirements {
    /// The token has to be for one of them.
    pub audiences: Vec<String>,
    pub algorithms: Vec<TokenAlgorithm>,
}

/// A time claim in seconds since the epoch, which may have a fraction.
fn time(claims: &Claims, name: &str) -> Result<Option<f64>, String> {
    match claims.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_f64()
            .filter(|time| time.is_finite())
            .map(Some)
            .ok_or_else(|| format!("the claim {name} is not a time")),
    }
}

impl Requirements {
    /// Checks everything but the signature and returns the algorithm to check that with.
    pub fn check(
        &self,
        candidate: &Candidate<'_>,
        now: SystemTime,
    ) -> Result<TokenAlgorithm, String> {
        let Candidate { token, claims } = candidate;
        if token.header.crit.is_some() {
            return Err("the token has a critical header that is not understood".to_owned());
        }
        let algorithm = token
            .header
            .alg
            .parse::<TokenAlgorithm>()
            .ok()
            .filter(|algorithm| self.algorithms.contains(algorithm))
            .ok_or_else(|| {
                let allowed: Vec<&str> = self.algorithms.iter().map(|a| a.id()).collect();
                format!(
                    "id token signed with unsupported algorithm, expected {allowed:?} got {:?}",
                    token.header.alg
                )
            })?;
        let audiences: Vec<&str> = match claims.get("aud") {
            Some(Value::String(audience)) => vec![audience.as_str()],
            Some(Value::Array(audiences)) => audiences
                .iter()
                .map(Value::as_str)
                .collect::<Option<_>>()
                .ok_or_else(|| "the claim aud is malformed".to_owned())?,
            _ => Vec::new(),
        };
        if !audiences
            .iter()
            .any(|audience| self.audiences.iter().any(|own| own == audience))
        {
            return Err(format!(
                "expected audience in {:?} got {audiences:?}",
                self.audiences
            ));
        }
        let now = now.duration_since(UNIX_EPOCH).unwrap_or_default();
        let expiry = time(claims, "exp")?.unwrap_or(0.0);
        if expiry < now.as_secs_f64() {
            return Err(format!("token is expired (Token Expiry: {expiry})"));
        }
        if let Some(start) = time(claims, "nbf")?
            && (now + NOT_BEFORE_LEEWAY).as_secs_f64() < start
        {
            return Err(format!(
                "current time before the nbf (not before) time: {start}"
            ));
        }
        Ok(algorithm)
    }
}
