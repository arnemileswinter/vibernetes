//! Authentication by a webhook: the TokenReviews it answers and how long its answers
//! hold. Tokens go to the webhook only and are nowhere kept.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, SystemTime};

use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;
use tokio::sync::OnceCell;
use v8s_crypto::mac::Fingerprints;
use v8s_crypto::random::RandomError;

use super::{AuthnError, Reviewed, TokenAuthenticator, UserInfo};
use crate::config_file::ConfigError;
use crate::expiring::Expiring;
use crate::kubeconfig;
use crate::remote::Remote;
use crate::settle::Asker;

const MAX_CACHED_ANSWERS: usize = 4096;
/// Bytes of a user; an answer with a longer one is not kept.
const MAX_CACHED_BYTES: usize = 16 * 1024;
const TIMEOUT: Duration = Duration::from_secs(30);

/// How the webhook is reached and used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookTokenConfig<'a> {
    /// The kubeconfig naming the webhook.
    pub kubeconfig: &'a Path,
    /// `v1` or `v1beta1`.
    pub version: &'a str,
    /// How long an answer holds, whether it knows the token or not. Zero is not at all.
    pub cache_ttl: Duration,
}

#[derive(Debug, Error)]
pub enum InvalidWebhook {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("unsupported version {0:?} of TokenReview: supported are v1 and v1beta1")]
    Version(String),
    #[error(transparent)]
    Random(#[from] RandomError),
}

/// The user of a token with the audiences it is good for, `None` for a token the
/// webhook does not know, or why it was not decided.
type Answer = Result<Option<Reviewed>, String>;
type Key = [u8; 32];

struct Shared {
    remote: Remote,
    api_version: &'static str,
    /// The audiences the server itself answers to.
    own_audiences: Vec<String>,
    cache_ttl: Duration,
    answers: Expiring<Key, Option<Reviewed>>,
    /// The reviews under way. Who asks the same meanwhile gets the same answer.
    pending: Mutex<HashMap<Key, Weak<OnceCell<Answer>>>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ReviewStatus {
    authenticated: bool,
    user: Option<ReviewedUser>,
    audiences: Option<Vec<String>>,
    error: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ReviewedUser {
    username: String,
    uid: Option<String>,
    groups: Option<Vec<String>>,
    extra: Option<BTreeMap<String, Vec<String>>>,
}

/// Reads the review a webhook returned for a token that has to be good for one of
/// `wanted`. A webhook that names no audiences vouches for the server's `own`.
fn answer(body: &[u8], api_version: &str, wanted: &[String], own: &[String]) -> Answer {
    let mut review: Value =
        serde_json::from_slice(body).map_err(|_| "the response is not JSON".to_owned())?;
    for (name, expected) in [("kind", "TokenReview"), ("apiVersion", api_version)] {
        if review.get(name).is_some_and(|found| found != expected) {
            return Err(format!("the response is not a {expected}"));
        }
    }
    let status = review
        .get_mut("status")
        .map(Value::take)
        .ok_or_else(|| "the response has no status".to_owned())?;
    let status = ReviewStatus::deserialize(status)
        .map_err(|_| "the status of the response cannot be read".to_owned())?;
    let named = status.audiences.unwrap_or_default();
    let good_for = if named.is_empty() { own } else { &named };
    let audiences: Vec<String> = wanted
        .iter()
        .filter(|audience| good_for.contains(audience))
        .cloned()
        .collect();
    if audiences.is_empty() {
        return Ok(None);
    }
    if !status.authenticated {
        // What the webhook says about it can quote the token.
        return match status.error.filter(|error| !error.is_empty()) {
            Some(_) => Err("the webhook refused the token with an error".to_owned()),
            None => Ok(None),
        };
    }
    let user = status.user.unwrap_or_default();
    if user.username.is_empty() {
        return Err("the webhook authenticated a token without naming a user".to_owned());
    }
    let user = UserInfo {
        name: user.username,
        uid: user.uid.unwrap_or_default(),
        groups: user.groups.unwrap_or_default(),
        extra: user.extra.unwrap_or_default(),
    };
    Ok(Some((user, audiences)))
}

fn size((user, audiences): &Reviewed) -> usize {
    let extra = user.extra.iter();
    let texts = [&user.name, &user.uid]
        .into_iter()
        .chain(&user.groups)
        .chain(audiences)
        .chain(extra.flat_map(|(key, values)| std::iter::once(key).chain(values)));
    texts.map(String::len).sum()
}

impl Shared {
    async fn review(&self, key: Key, body: String, wanted: &[String]) -> Answer {
        let response = self
            .remote
            .post(body.into(), TIMEOUT)
            .await
            .map_err(|error| {
                tracing::error!(%error, "the token authentication webhook failed");
                "the token authentication webhook failed".to_owned()
            })?;
        let answer = answer(&response, self.api_version, wanted, &self.own_audiences)?;
        let known = answer.as_ref();
        if known.is_none_or(|reviewed| size(reviewed) <= MAX_CACHED_BYTES) {
            self.answers.put(key, answer.clone(), self.cache_ttl);
        }
        Ok(answer)
    }

    async fn ask(&self, key: Key, body: String, wanted: &[String]) -> Answer {
        let cell = {
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            pending.retain(|_, cell| cell.strong_count() > 0);
            let known = pending.get(&key).and_then(Weak::upgrade);
            known.unwrap_or_else(|| {
                let cell = Arc::new(OnceCell::new());
                pending.insert(key, Arc::downgrade(&cell));
                cell
            })
        };
        cell.get_or_init(|| self.review(key, body, wanted))
            .await
            .clone()
    }
}

/// Authenticates bearer tokens by asking a webhook.
pub struct WebhookTokenAuthenticator {
    shared: Arc<Shared>,
    fingerprints: Fingerprints,
    asker: Asker,
}

impl WebhookTokenAuthenticator {
    /// `own_audiences` are those the server itself answers to.
    ///
    /// # Errors
    /// When the kubeconfig or the version cannot be used.
    pub fn new(
        config: &WebhookTokenConfig<'_>,
        own_audiences: Vec<String>,
    ) -> Result<Self, InvalidWebhook> {
        let api_version = match config.version {
            "v1" => "authentication.k8s.io/v1",
            "v1beta1" => "authentication.k8s.io/v1beta1",
            other => return Err(InvalidWebhook::Version(other.to_owned())),
        };
        let remote = kubeconfig::load(config.kubeconfig)?;
        Ok(Self {
            shared: Arc::new(Shared {
                remote,
                api_version,
                own_audiences,
                cache_ttl: config.cache_ttl,
                answers: Expiring::new(MAX_CACHED_ANSWERS),
                pending: Mutex::new(HashMap::new()),
            }),
            fingerprints: Fingerprints::new()?,
            asker: Asker::new(),
        })
    }

    fn decide(&self, token: &str, wanted: &[String]) -> Result<Option<Reviewed>, AuthnError> {
        let mut parts = vec![token.as_bytes()];
        parts.extend(wanted.iter().map(String::as_bytes));
        let key = self.fingerprints.of(&parts);
        if let Some(known) = self.shared.answers.get(&key) {
            return Ok(known);
        }
        let name: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
        let answer: Option<Answer> = self.asker.ask(&name, || {
            let shared = Arc::clone(&self.shared);
            let wanted = wanted.to_vec();
            let body = json!({
                "apiVersion": shared.api_version,
                "kind": "TokenReview",
                "metadata": {},
                "spec": {"token": token, "audiences": wanted},
                "status": {"user": {}},
            })
            .to_string();
            async move { shared.ask(key, body, &wanted).await }
        });
        answer
            .ok_or(AuthnError::Undecided)?
            .map_err(AuthnError::Refused)
    }
}

impl TokenAuthenticator for WebhookTokenAuthenticator {
    fn authenticate_token(
        &self,
        token: &str,
        _now: SystemTime,
    ) -> Result<Option<UserInfo>, AuthnError> {
        let reviewed = self.decide(token, &self.shared.own_audiences)?;
        Ok(reviewed.map(|(user, _)| user))
    }

    fn authenticate_for(
        &self,
        token: &str,
        audiences: &[String],
        _now: SystemTime,
    ) -> Option<Result<Option<Reviewed>, AuthnError>> {
        Some(self.decide(token, audiences))
    }

    fn passes_on(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::testing::Server;
    use crate::settle::settled;

    const API: &str = "https://api";

    fn review(status: &Value) -> Value {
        json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "status": status,
        })
    }

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(ToString::to_string).collect()
    }

    fn authenticator(server: &Server, cache_ttl: Duration) -> WebhookTokenAuthenticator {
        let kubeconfig = server.kubeconfig("/authenticate");
        let config = WebhookTokenConfig {
            kubeconfig: &kubeconfig,
            version: "v1",
            cache_ttl,
        };
        WebhookTokenAuthenticator::new(&config, strings(&[API])).unwrap()
    }

    #[test]
    fn audiences_of_an_answer() {
        let named = |wanted: &[&str], audiences: &[&str]| {
            let status = json!({
                "authenticated": true,
                "user": {"username": "somebody"},
                "audiences": audiences,
            });
            answer(
                review(&status).to_string().as_bytes(),
                "authentication.k8s.io/v1",
                &strings(wanted),
                &strings(&[API]),
            )
            .unwrap()
            .map(|(_, audiences)| audiences)
        };
        assert_eq!(named(&[API], &[]), Some(strings(&[API])));
        assert_eq!(named(&[API], &[API]), Some(strings(&[API])));
        assert_eq!(named(&["other"], &[]), None);
        assert_eq!(named(&[API], &["other"]), None);
        assert_eq!(
            named(&["a", "b", "c"], &["c", "a", "d"]),
            Some(strings(&["a", "c"]))
        );
    }

    #[test]
    fn answers() {
        let decide = |status: Value| {
            answer(
                review(&status).to_string().as_bytes(),
                "authentication.k8s.io/v1",
                &strings(&[API]),
                &strings(&[API]),
            )
        };
        assert_eq!(
            decide(json!({"authenticated": true, "user": {
                "username": "person@place.com",
                "uid": "abcd-1234",
                "groups": ["a", "b"],
                "extra": {"foo": ["bar", "baz"]},
            }})),
            Ok(Some((
                UserInfo {
                    name: "person@place.com".to_owned(),
                    uid: "abcd-1234".to_owned(),
                    groups: strings(&["a", "b"]),
                    extra: [("foo".to_owned(), strings(&["bar", "baz"]))].into(),
                },
                strings(&[API]),
            )))
        );
        assert_eq!(decide(json!({"authenticated": false})), Ok(None));
        assert_eq!(decide(json!({"user": {"username": "a"}})), Ok(None));
        let refusal = decide(json!({"error": "sec-ret is expired"})).unwrap_err();
        assert!(!refusal.contains("sec-ret"), "{refusal}");
        assert!(decide(json!({"authenticated": true})).is_err());
        assert!(decide(json!({"authenticated": "true"})).is_err());
        assert!(decide(Value::Null).is_err());
        let other = json!({"kind": "Status", "status": {"authenticated": true}}).to_string();
        assert!(answer(other.as_bytes(), "authentication.k8s.io/v1", &[], &[]).is_err());
    }

    #[tokio::test]
    async fn the_webhook_is_asked_once_for_a_token() {
        let server = Server::start(|received| {
            let known = received.body["spec"]["token"] == "good";
            let status = json!({"authenticated": known, "user": {"username": "jane"}});
            (200, review(&status))
        })
        .await;
        let webhook = authenticator(&server, Duration::from_secs(120));
        let now = SystemTime::now();
        for _ in 0..2 {
            for (token, name) in [("good", Some("jane")), ("bad", None)] {
                let user = settled(|| webhook.authenticate_token(token, now))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(user.map(|user| user.name).as_deref(), name);
            }
        }
        let received = server.received();
        assert_eq!(received.len(), 2);
        assert_eq!(received[0].path, "/authenticate");
        assert_eq!(received[0].authorization.as_deref(), Some("Bearer caller"));
        assert_eq!(received[0].body["spec"]["audiences"], json!([API]));

        let other = strings(&["other"]);
        let reviewed = settled(|| webhook.authenticate_for("good", &other, now));
        assert!(matches!(reviewed.await.unwrap(), Some(Ok(None))));
        assert_eq!(
            server.received().len(),
            3,
            "audiences are part of the question"
        );
    }

    #[tokio::test]
    async fn a_user_with_long_fields_is_not_kept() {
        let server = Server::start(|_| {
            let group = "x".repeat(MAX_CACHED_BYTES);
            let user = json!({"username": "jane", "groups": [group]});
            (200, review(&json!({"authenticated": true, "user": user})))
        })
        .await;
        let webhook = authenticator(&server, Duration::from_secs(120));
        for _ in 0..2 {
            let result = settled(|| webhook.authenticate_token("good", SystemTime::now()));
            assert!(result.await.unwrap().is_ok());
        }
        assert_eq!(server.received().len(), 2);
    }

    #[tokio::test]
    async fn failures_authenticate_nobody_and_are_not_kept() {
        let server = Server::start(|_| (403, Value::Null)).await;
        let webhook = authenticator(&server, Duration::from_secs(120));
        for _ in 0..2 {
            let result = settled(|| webhook.authenticate_token("good", SystemTime::now()));
            assert!(matches!(result.await.unwrap(), Err(AuthnError::Refused(_))));
        }
        assert_eq!(server.received().len(), 2);
        let unsettled = webhook.authenticate_token("good", SystemTime::now());
        assert!(matches!(unsettled, Err(AuthnError::Undecided)));
    }

    #[tokio::test]
    async fn who_asks_at_the_same_time_shares_the_answer() {
        let server = Server::start(|_| {
            let status = json!({"authenticated": true, "user": {"username": "jane"}});
            (200, review(&status))
        })
        .await;
        let webhook = authenticator(&server, Duration::ZERO);
        let ask = || settled(|| webhook.authenticate_token("good", SystemTime::now()));
        let (one, two) = tokio::join!(ask(), ask());
        assert!(one.unwrap().is_ok() && two.unwrap().is_ok());
        assert_eq!(server.received().len(), 1);
    }
}
