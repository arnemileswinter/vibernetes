//! Bearer tokens of callers that present no client certificate: the API server says
//! through a TokenReview whose they are.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::header::{AUTHORIZATION, SEC_WEBSOCKET_PROTOCOL};
use http::{HeaderMap, HeaderValue};
use serde_json::{Value, json};
use tokio::time::Instant;
use v8s_api::client::{Client, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceScope};

use super::auth::User;
use super::websocket;

const TOKEN_REVIEWS: GroupVersionResource =
    GroupVersionResource::from_static("authentication.k8s.io", "v1", "tokenreviews");

/// The subprotocol a WebSocket client that cannot set headers offers its token as.
const PROTOCOL_PREFIX: &str = "base64url.bearer.authorization.k8s.io.";
/// The group of everyone whose identity is proven.
const AUTHENTICATED: &str = "system:authenticated";
/// Users remembered by their tokens.
const CACHE_ENTRIES: usize = 256;
const CACHE_TTL: Duration = Duration::from_secs(120);
const REVIEW_TIMEOUT: Duration = Duration::from_secs(10);

/// The token of an `Authorization: Bearer` header.
fn bearer(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?.trim();
    let mut parts = value.splitn(3, ' ');
    let scheme = parts.next()?;
    let token = parts.next()?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then(|| token.to_owned())
}

/// The token among the subprotocols a WebSocket client offers, and the other ones. One
/// other at least has to be there for the server to choose.
fn offered(headers: &HeaderMap) -> Option<(String, HeaderValue)> {
    if !websocket::is_upgrade(headers, "websocket") {
        return None;
    }
    let (tokens, others): (Vec<&str>, Vec<&str>) =
        websocket::offered_protocols(headers).partition(|p| p.starts_with(PROTOCOL_PREFIX));
    let [token] = tokens[..] else {
        return None;
    };
    if others.is_empty() {
        return None;
    }
    let token = URL_SAFE_NO_PAD
        .decode(token.strip_prefix(PROTOCOL_PREFIX)?)
        .ok()?;
    let token = String::from_utf8(token).ok().filter(|t| !t.is_empty())?;
    Some((token, HeaderValue::from_str(&others.join(",")).ok()?))
}

/// Takes the bearer token out of the headers of a request, which are handed on to the
/// runtime when it opens a session.
pub(crate) fn take(headers: &mut HeaderMap) -> Option<String> {
    let bearer = bearer(headers);
    headers.remove(AUTHORIZATION);
    let offered = offered(headers).map(|(token, others)| {
        headers.insert(SEC_WEBSOCKET_PROTOCOL, others);
        token
    });
    bearer.or(offered)
}

/// The user a TokenReview names, if it vouches for the token.
fn reviewed(review: &Value) -> Option<User> {
    let status = &review["status"];
    if status["authenticated"] != true {
        return None;
    }
    let user = &status["user"];
    let mut groups: Vec<String> =
        serde_json::from_value(user["groups"].clone()).unwrap_or_default();
    if !groups.iter().any(|group| group == AUTHENTICATED) {
        groups.push(AUTHENTICATED.to_owned());
    }
    Some(User {
        name: user["username"].as_str()?.to_owned(),
        uid: user["uid"].as_str().unwrap_or_default().to_owned(),
        groups,
        extra: serde_json::from_value(user["extra"].clone()).unwrap_or_default(),
    })
}

/// Users by the digest of their token, and when they are to be asked about again.
type Remembered = HashMap<[u8; 32], (Arc<User>, Instant)>;

pub(crate) struct Authenticator {
    client: Arc<dyn Client>,
    /// Goes into the digest a token is remembered by, so that the memory of the process
    /// holds nothing a token can be looked up with. Nothing is remembered without it.
    salt: Option<[u8; 32]>,
    cache: Mutex<Remembered>,
}

impl Authenticator {
    pub(crate) fn new(client: Arc<dyn Client>) -> Self {
        Self {
            client,
            salt: v8s_crypto::random::bytes().ok(),
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Whose token it is; `None` for one the API server does not vouch for or cannot be
    /// asked about.
    pub(crate) async fn user(&self, token: &str) -> Option<Arc<User>> {
        let key = self
            .salt
            .map(|salt| v8s_crypto::digest::sha256(&[&salt[..], token.as_bytes()].concat()));
        let now = Instant::now();
        if let Some(key) = &key {
            let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((user, _)) = cache.get(key).filter(|(_, expires)| *expires > now) {
                return Some(user.clone());
            }
        }
        let review = json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": {"token": token},
        });
        let scope = ResourceScope::all(TOKEN_REVIEWS);
        let options = WriteOptions::default();
        let request = self
            .client
            .create(&scope, Bytes::from(review.to_string()), &options);
        let review = match tokio::time::timeout(REVIEW_TIMEOUT, request).await {
            Ok(Ok(answer)) => answer.decode::<Value>().ok()?,
            Ok(Err(status)) => {
                tracing::warn!(%status, "token review failed");
                return None;
            }
            Err(_) => {
                tracing::warn!("token review timed out");
                return None;
            }
        };
        let user = Arc::new(reviewed(&review)?);
        if let Some(key) = key {
            let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            if cache.len() >= CACHE_ENTRIES {
                cache.retain(|_, (_, expires)| *expires > now);
                if cache.len() >= CACHE_ENTRIES {
                    cache.clear();
                }
            }
            cache.insert(key, (user.clone(), now + CACHE_TTL));
        }
        Some(user)
    }
}

#[cfg(test)]
mod header_tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(*name, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn a_bearer_token_leaves_the_headers() {
        for (value, token) in [
            ("Bearer abc", Some("abc")),
            ("bearer abc more", Some("abc")),
            ("Bearer ", None),
            ("Bearer  abc", None),
            ("Basic abc", None),
            ("abc", None),
        ] {
            let mut headers = headers(&[("authorization", value), ("accept", "text/plain")]);
            assert_eq!(take(&mut headers).as_deref(), token, "{value:?}");
            assert_eq!(headers.len(), 1, "{value:?}");
        }
    }

    #[test]
    fn a_websocket_client_offers_its_token_as_a_protocol() {
        let encoded = URL_SAFE_NO_PAD.encode("abc");
        let token = format!("{PROTOCOL_PREFIX}{encoded}");
        let upgrade = |protocols: &str| {
            headers(&[
                ("connection", "Upgrade"),
                ("upgrade", "websocket"),
                ("sec-websocket-protocol", protocols),
            ])
        };
        let mut request = upgrade(&format!("v5.channel.k8s.io, {token}"));
        assert_eq!(take(&mut request).as_deref(), Some("abc"));
        assert_eq!(request["sec-websocket-protocol"], "v5.channel.k8s.io");
        for refused in [
            token.clone(),
            format!("a, {token}, {token}"),
            format!("a, {PROTOCOL_PREFIX}!!"),
            format!("a, {PROTOCOL_PREFIX}"),
            "a".to_owned(),
        ] {
            assert_eq!(take(&mut upgrade(&refused)), None, "{refused}");
        }
        let mut plain = headers(&[("sec-websocket-protocol", &format!("a, {token}"))]);
        assert_eq!(take(&mut plain), None);
    }
}
