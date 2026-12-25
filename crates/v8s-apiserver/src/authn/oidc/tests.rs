use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

use serde_json::json;
use v8s_crypto::alg::KeyType;
use v8s_crypto::key::{KeySet, PrivateKey};

use super::super::{OpenIdMetadata, jwt};
use super::*;
use crate::remote::testing::{Server, temporary};
use crate::settle::settled;

const AUDIENCE: &str = "my-client";
const WELL_KNOWN: &str = "/.well-known/openid-configuration";

/// An issuer: a server with documents that can be exchanged, and a key.
struct TestIssuer {
    server: Server,
    documents: Arc<Mutex<HashMap<String, Value>>>,
    key: PrivateKey,
}

fn document(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

fn seconds_from_now(seconds: i64) -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    i64::try_from(now.as_secs()).unwrap() + seconds
}

impl TestIssuer {
    async fn start() -> Self {
        let documents = Arc::new(Mutex::new(HashMap::<String, Value>::new()));
        let served = Arc::clone(&documents);
        let server = Server::start(move |request| {
            let known = served.lock().unwrap().get(&request.path).cloned();
            known.map_or((404, Value::Null), |document| (200, document))
        })
        .await;
        let key = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
        let issuer = Self {
            server,
            documents,
            key,
        };
        issuer.publish(&issuer.key);
        issuer
    }

    fn put(&self, path: &str, document: Value) {
        let mut documents = self.documents.lock().unwrap();
        documents.insert(path.to_owned(), document);
    }

    fn publish(&self, key: &PrivateKey) {
        let url = &self.server.url;
        let keys = KeySet::new([key.public_key().clone()]);
        let metadata = OpenIdMetadata::new(url, &format!("{url}/keys"), &keys).unwrap();
        self.put(WELL_KNOWN, document(&metadata.configuration()));
        self.put("/keys", document(&metadata.jwks()));
    }

    /// How often the keys were fetched.
    fn fetches(&self) -> usize {
        let received = self.server.received();
        received.iter().filter(|r| r.path == "/keys").count()
    }

    /// Valid claims with these put over them; `null` takes one away.
    fn claims(&self, changes: Value) -> Value {
        let mut claims = json!({
            "iss": self.server.url,
            "aud": AUDIENCE,
            "exp": seconds_from_now(600),
            "username": "jane",
        });
        let Value::Object(changes) = changes else {
            panic!("no object");
        };
        for (name, value) in changes {
            claims[name] = value;
        }
        claims.as_object_mut().unwrap().retain(|_, v| !v.is_null());
        claims
    }

    fn token(&self, changes: Value) -> String {
        sign(&self.key, &self.claims(changes))
    }

    /// The configuration of this issuer with these fields next to `issuer`.
    fn configuration(&self, fields: Value) -> String {
        let mut jwt = json!({
            "issuer": {
                "url": self.server.url,
                "certificateAuthority": self.server.authority_pem,
                "audiences": [AUDIENCE, "other-client"],
                "audienceMatchPolicy": "MatchAny",
            },
            "claimMappings": {"username": {"claim": "username", "prefix": ""}},
        });
        let Value::Object(fields) = fields else {
            panic!("no object");
        };
        for (name, value) in fields {
            jwt[name] = value;
        }
        json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "AuthenticationConfiguration",
            "jwt": [jwt],
        })
        .to_string()
    }

    async fn authenticators(&self, fields: Value) -> Arc<JwtAuthenticators> {
        let path = temporary(&self.configuration(fields));
        let (_, authenticators) =
            AuthenticationConfig::open(&path, "https://own", Outside::default()).unwrap();
        assert!(discovered(&authenticators.set(), Duration::from_secs(20)).await);
        authenticators
    }
}

/// Waits until every issuer is discovered, for as long as `patience` lasts.
async fn discovered(set: &Set, patience: Duration) -> bool {
    let all = async {
        while set
            .iter()
            .any(|known| known.followed.provider.keys().is_none())
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(patience, all).await.is_ok()
}

fn sign(key: &PrivateKey, claims: &Value) -> String {
    jwt::sign(key, claims.to_string().as_bytes()).unwrap()
}

async fn authenticate(
    authenticators: &JwtAuthenticators,
    token: &str,
) -> Result<Option<UserInfo>, String> {
    settled(|| authenticators.authenticate_token(token, SystemTime::now()))
        .await
        .unwrap()
        .map_err(|e| e.to_string())
}

fn user(name: &str, groups: &[&str]) -> UserInfo {
    UserInfo {
        name: name.to_owned(),
        groups: groups.iter().map(ToString::to_string).collect(),
        ..UserInfo::default()
    }
}

/// Whom a valid token with these claims makes with this configuration.
async fn mapped(fields: Value, claims: Value) -> Result<UserInfo, String> {
    let issuer = TestIssuer::start().await;
    let authenticators = issuer.authenticators(fields).await;
    let token = issuer.token(claims);
    authenticate(&authenticators, &token)
        .await
        .map(Option::unwrap)
}

#[tokio::test]
async fn tokens_that_are_verified_or_not() {
    let issuer = TestIssuer::start().await;
    let authenticators = issuer.authenticators(json!({})).await;
    let decide = async |changes: Value| {
        let token = issuer.token(changes);
        authenticate(&authenticators, &token).await
    };
    let jane = Ok(Some(user("jane", &[])));
    assert_eq!(decide(json!({})).await, jane);
    assert_eq!(decide(json!({"aud": ["a", "other-client"]})).await, jane);
    assert_eq!(decide(json!({"nbf": seconds_from_now(240)})).await, jane);
    for (changes, want) in [
        (json!({"aud": "my-client2"}), "expected audience"),
        (json!({"aud": []}), "expected audience"),
        (json!({"aud": null}), "expected audience"),
        (json!({"exp": seconds_from_now(-1)}), "token is expired"),
        (json!({"exp": null}), "token is expired"),
        (json!({"exp": "soon"}), "not a time"),
        (json!({"nbf": seconds_from_now(360)}), "not before"),
        (json!({"username": null}), "claim not present"),
        (json!({"username": 1}), "not a string"),
        (json!({"username": ""}), "is empty"),
    ] {
        let refusal = decide(changes.clone()).await.unwrap_err();
        assert!(
            refusal.starts_with("oidc: ") && refusal.contains(want),
            "{changes}: {refusal}"
        );
    }
    for issuer in ["https://other", "https://own", ""] {
        assert_eq!(decide(json!({"iss": issuer})).await, Ok(None), "{issuer}");
    }
    assert_eq!(authenticate(&authenticators, "opaque").await, Ok(None));
}

#[tokio::test]
async fn signatures_that_do_not_count() {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let issuer = TestIssuer::start().await;
    let authenticators = issuer.authenticators(json!({})).await;
    let good = issuer.token(json!({}));
    let parts: Vec<&str> = good.split('.').collect();
    let with_header = |header: Value| {
        let header = URL_SAFE_NO_PAD.encode(header.to_string());
        format!("{header}.{}.{}", parts[1], parts[2])
    };
    let kid = issuer.key.public_key().id().to_owned();
    for header in [
        json!({"alg": "none"}),
        json!({"alg": "HS256", "kid": kid}),
        json!({"alg": "EdDSA", "kid": kid}),
        json!({"alg": "RS256", "kid": kid}),
        json!({"alg": "ES384", "kid": kid}),
        json!({"alg": "ES256", "kid": kid, "crit": ["exp"]}),
        json!({"alg": "ES256", "kid": kid, "typ": "JWT"}),
        json!({"alg": "ES256", "kid": "another"}),
    ] {
        let token = with_header(header.clone());
        assert!(
            authenticate(&authenticators, &token).await.is_err(),
            "{header}"
        );
    }
    let unsigned = format!("{}.{}.", parts[0], parts[1]);
    assert!(authenticate(&authenticators, &unsigned).await.is_err());
    let foreign = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
    let foreign = sign(&foreign, &issuer.claims(json!({})));
    assert!(authenticate(&authenticators, &foreign).await.is_err());
    // Whoever sends such tokens does not make the server fetch keys without end.
    for _ in 0..10 {
        assert!(authenticate(&authenticators, &foreign).await.is_err());
    }
    assert!(issuer.fetches() <= 4, "{}", issuer.fetches());
}

#[tokio::test]
async fn a_fetch_that_fails_fails_for_all_who_wait() {
    let issuer = TestIssuer::start().await;
    let authenticators = issuer.authenticators(json!({})).await;
    issuer.documents.lock().unwrap().remove("/keys");
    let before = issuer.fetches();
    let foreign = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
    let foreign = sign(&foreign, &issuer.claims(json!({})));
    let mut requests = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let (authenticators, token) = (Arc::clone(&authenticators), foreign.clone());
        requests.spawn(async move { authenticate(&authenticators, &token).await.is_err() });
    }
    assert_eq!(requests.join_all().await, [true; 20]);
    assert!(authenticate(&authenticators, &foreign).await.is_err());
    assert_eq!(issuer.fetches() - before, 1);
    // Who has a good token does not notice.
    let good = issuer.token(json!({}));
    assert!(authenticate(&authenticators, &good).await.is_ok());
}

#[tokio::test]
async fn an_issuer_changes_its_key() {
    let issuer = TestIssuer::start().await;
    let authenticators = issuer.authenticators(json!({})).await;
    let old = issuer.token(json!({}));
    let next = PrivateKey::generate(KeyType::EcdsaP384).unwrap();
    issuer.publish(&next);
    let new = sign(&next, &issuer.claims(json!({})));
    let jane = Ok(Some(user("jane", &[])));
    assert_eq!(authenticate(&authenticators, &old).await, jane);
    assert_eq!(authenticate(&authenticators, &new).await, jane);
    assert!(authenticate(&authenticators, &old).await.is_err());
}

#[tokio::test]
async fn names_of_the_cluster_are_out_of_reach() {
    let claim = |prefix: &str| {
        json!({"claimMappings": {
            "username": {"claim": "username", "prefix": prefix},
            "groups": {"claim": "groups", "prefix": prefix},
        }})
    };
    let expression = json!({"claimMappings": {
        "username": {"expression": "claims.username"},
        "groups": {"expression": "claims.groups"},
    }});
    for claims in [
        json!({"username": "system:admin", "groups": []}),
        json!({"username": "system:node:a", "groups": []}),
        json!({"username": "vibernetes:admin", "groups": []}),
        json!({"groups": ["a", "system:masters"]}),
        json!({"groups": "system:masters"}),
        json!({"groups": ["vibernetes:cluster-admins"]}),
    ] {
        for fields in [claim(""), expression.clone()] {
            let refusal = mapped(fields, claims.clone()).await.unwrap_err();
            assert!(
                refusal.contains("is reserved for the cluster itself"),
                "{refusal}"
            );
        }
        // In two halves, which neither the configuration nor the token shows.
        let halves: Value = document(claims.to_string().replace("system:", "tem:").as_bytes());
        if halves != claims {
            assert!(mapped(claim("sys"), halves).await.is_err(), "{claims}");
        }
    }
    assert_eq!(
        mapped(
            claim("oidc:"),
            json!({"username": "system:a", "groups": ["system:masters"]})
        )
        .await,
        Ok(user("oidc:system:a", &["oidc:system:masters"]))
    );
}

#[tokio::test]
async fn claims_as_they_are() {
    let email = json!({"claimMappings": {"username": {"claim": "email", "prefix": ""}}});
    let claims = |verified: Value| json!({"email": "jane@example.com", "email_verified": verified});
    let jane = Ok(user("jane@example.com", &[]));
    assert_eq!(mapped(email.clone(), claims(json!(true))).await, jane);
    assert_eq!(mapped(email.clone(), claims(Value::Null)).await, jane);
    assert!(mapped(email.clone(), claims(json!(false))).await.is_err());
    assert!(mapped(email, claims(json!("false"))).await.is_err());

    let groups = json!({
        "claimMappings": {
            "username": {"claim": "username", "prefix": "oidc:"},
            "groups": {"claim": "groups", "prefix": "groups:"},
            "uid": {"claim": "uid"},
        },
        "claimValidationRules": [{"claim": "hd", "requiredValue": "example.com"}],
    });
    let claims = |groups: Value| json!({"uid": "1234", "hd": "example.com", "groups": groups});
    let jane = |groups: &[&str]| {
        Ok(UserInfo {
            uid: "1234".to_owned(),
            ..user("oidc:jane", groups)
        })
    };
    for (given, want) in [
        (
            json!(["team1", "team2"]),
            &["groups:team1", "groups:team2"][..],
        ),
        (json!("team1"), &["groups:team1"][..]),
        (Value::Null, &[][..]),
    ] {
        assert_eq!(mapped(groups.clone(), claims(given)).await, jane(want));
    }
    assert!(mapped(groups.clone(), claims(json!(42))).await.is_err());
    assert!(
        mapped(groups.clone(), claims(json!(["a", 42])))
            .await
            .is_err()
    );
    for (changes, want) in [
        (json!({"hd": "example.com"}), "uid"),
        (json!({"uid": "1"}), "required claim hd not present"),
        (
            json!({"uid": "1", "hd": "example.org"}),
            "required claim hd value does not match",
        ),
        (
            json!({"uid": "1", "hd": ["example.com"]}),
            "required claim hd value does not match",
        ),
    ] {
        let refusal = mapped(groups.clone(), changes).await.unwrap_err();
        assert!(refusal.contains(want), "{refusal}");
    }
}

#[tokio::test]
async fn claims_through_expressions() {
    let fields = json!({
        "claimMappings": {
            "username": {"expression": "claims.turtle.name__dot__io + ':' + claims.username"},
            "groups": {"expression": "claims.roles.split(',') + claims.?more.orValue([''])"},
            "uid": {"expression": "string(claims.number)"},
            "extra": [
                {"key": "example.org/foo", "valueExpression": "claims.foo"},
                {"key": "example.org/empty", "valueExpression": "''"},
                {"key": "example.org/null", "valueExpression": "null"},
            ],
        },
        "claimValidationRules": [
            {"expression": "sets.equivalent([claims.aud], ['my-client'])"},
        ],
        "userValidationRules": [
            {"expression": "user.username.startsWith('t:')", "message": "a turtle only"},
            {"expression": "!('bar' in user.groups) && user.extra.example__dot__org__slash__foo[0] == 'x'"},
        ],
    });
    let claims = |roles: &str, name: &str| {
        json!({
            "turtle": {"name.io": name}, "roles": roles, "number": 7, "foo": ["x", ""],
            "jti": "the-id",
        })
    };
    let made = mapped(fields.clone(), claims("a,b", "t")).await.unwrap();
    let mut want = user("t:jane", &["a", "b"]);
    want.uid = "7".to_owned();
    want.extra = [
        ("example.org/foo".to_owned(), vec!["x".to_owned()]),
        (
            super::super::CREDENTIAL_ID_KEY.to_owned(),
            vec!["JTI=the-id".to_owned()],
        ),
    ]
    .into();
    assert_eq!(made, want);
    let refusal = mapped(fields.clone(), claims("a", "s")).await.unwrap_err();
    assert!(refusal.contains("failed: a turtle only"), "{refusal}");
    assert!(mapped(fields.clone(), claims("bar", "t")).await.is_err());
    assert!(mapped(fields, json!({})).await.is_err());

    for (username, claims) in [
        ("claims.username", json!({"username": 1})),
        ("claims.username", json!({"username": ""})),
        ("claims.missing", json!({})),
    ] {
        let fields = json!({"claimMappings": {"username": {"expression": username}}});
        assert!(mapped(fields, claims).await.is_err(), "{username}");
    }
    let not_a_rule = json!({"claimValidationRules": [{"expression": "claims.username"}]});
    assert!(mapped(not_a_rule, json!({})).await.is_err());
}

const GROUPS: &str = "/groups";

fn distributed() -> Value {
    json!({"claimMappings": {
        "username": {"claim": "username", "prefix": ""},
        "groups": {"claim": "groups", "prefix": ""},
    }})
}

#[tokio::test]
async fn groups_from_their_source() {
    let issuer = TestIssuer::start().await;
    let authenticators = issuer.authenticators(distributed()).await;
    let sources = |source: Value| json!({"_claim_names": {"groups": "src1"}, "_claim_sources": {"src1": source}});
    let endpoint = format!("{}{GROUPS}", issuer.server.url);
    let source = |token: &str| sources(json!({"endpoint": endpoint, "access_token": token}));
    let decide = async |changes: Value| {
        let token = issuer.token(changes);
        authenticate(&authenticators, &token).await
    };
    let groups = |changes: Value| Value::String(issuer.token(changes));

    issuer.put(GROUPS, groups(json!({"groups": ["team1", "team2"]})));
    let jane = Ok(Some(user("jane", &["team1", "team2"])));
    assert_eq!(decide(source("groups-token")).await, jane);
    assert_eq!(decide(source("groups-token")).await, jane);
    let asked: Vec<_> = issuer.server.received();
    let asked: Vec<_> = asked.iter().filter(|r| r.path == GROUPS).collect();
    assert_eq!(asked.len(), 1, "a claim is cached");
    assert_eq!(
        asked[0].authorization.as_deref(),
        Some("Bearer groups-token")
    );

    for (answer, access_token) in [
        (
            json!({"groups": ["a"], "aud": "your-client"}),
            "wrong-audience",
        ),
        (json!({"groups": ["a"], "exp": 1}), "expired"),
        (json!({"grps": ["a"]}), "without-the-claim"),
        (json!({"groups": ["system:masters"]}), "reserved"),
        (
            json!({"groups": ["a"], "iss": "http://127.0.0.1:1"}),
            "not-https",
        ),
    ] {
        issuer.put(GROUPS, groups(answer));
        assert!(
            decide(source(access_token)).await.is_err(),
            "{access_token}"
        );
    }
    let foreign = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
    let foreign = sign(&foreign, &issuer.claims(json!({"groups": ["a"]})));
    issuer.put(GROUPS, Value::String(foreign));
    assert!(decide(source("foreign-key")).await.is_err());

    issuer.put(GROUPS, groups(json!({"groups": ["a".repeat(20_000)]})));
    let asked = || {
        issuer
            .server
            .received()
            .iter()
            .filter(|r| r.path == GROUPS)
            .count()
    };
    let before = asked();
    for _ in 0..2 {
        assert!(decide(source("long")).await.is_ok());
    }
    assert_eq!(asked() - before, 2, "a long claim is not cached");

    let mut own = source("not-asked");
    own["groups"] = json!(["own"]);
    assert_eq!(decide(own).await, Ok(Some(user("jane", &["own"]))));
    let aggregated = sources(json!({"JWT": "some.jwt.token"}));
    assert_eq!(decide(aggregated).await, Ok(Some(user("jane", &[]))));
    for malformed in [
        json!({"_claim_names": {"groups": "src1"}}),
        json!({"_claim_names": {"groups": "src1"}, "_claim_sources": {}}),
        json!({"_claim_names": {"groups": {}}, "_claim_sources": {}}),
        sources(json!({"endpoint": "http://127.0.0.1:1/groups"})),
    ] {
        assert!(decide(malformed.clone()).await.is_err(), "{malformed}");
    }
}

#[tokio::test]
async fn what_a_claim_names_is_outside() {
    let issuer = TestIssuer::start().await;
    let authenticators = issuer.authenticators(distributed()).await;
    let port = issuer.server.url.rsplit(':').next().unwrap();
    let inside = format!("https://localhost:{port}");
    let refusal = async |endpoint: String, access_token: &str| {
        let token = issuer.token(json!({
            "_claim_names": {"groups": "src1"},
            "_claim_sources": {"src1": {"endpoint": endpoint, "access_token": access_token}},
        }));
        let refusal = authenticate(&authenticators, &token).await.unwrap_err();
        for detail in [
            "lookup",
            "dial",
            "allowed",
            "certificate",
            "127.0.0.1",
            "status",
        ] {
            assert!(!refusal.contains(detail), "{refusal}");
        }
        refusal
    };
    let unreachable = refusal(format!("{inside}{GROUPS}"), "a").await;
    assert!(unreachable.contains("no usable response"), "{unreachable}");
    let known = format!("{}{GROUPS}", issuer.server.url);
    assert_eq!(refusal(known.clone(), "b").await, unreachable);
    issuer.put(GROUPS, Value::String(issuer.token(json!({"iss": inside}))));
    let undiscovered = refusal(known, "c").await;
    assert!(
        undiscovered.contains("cannot be discovered"),
        "{undiscovered}"
    );
}

#[tokio::test]
async fn the_keys_of_an_issuer_a_claim_names_do_not_hold_for_ever() {
    let issuer = TestIssuer::start().await;
    let authenticators = issuer.authenticators(distributed()).await;
    let answer = issuer.token(json!({"groups": ["a"]}));
    issuer.put(GROUPS, Value::String(answer));
    let endpoint = format!("{}{GROUPS}", issuer.server.url);
    let fetches = async |access_token: &str| {
        let token = issuer.token(json!({
            "_claim_names": {"groups": "src1"},
            "_claim_sources": {"src1": {"endpoint": endpoint, "access_token": access_token}},
        }));
        assert!(authenticate(&authenticators, &token).await.is_ok());
        issuer.fetches()
    };
    let first = fetches("a").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(fetches("b").await, first + 1);
}

#[tokio::test]
async fn an_issuer_that_cannot_be_discovered() {
    let issuer = TestIssuer::start().await;
    issuer.put(
        WELL_KNOWN,
        json!({"issuer": "https://other", "jwks_uri": format!("{}/keys", issuer.server.url)}),
    );
    let path = temporary(&issuer.configuration(json!({})));
    let (_, authenticators) =
        AuthenticationConfig::open(&path, "https://own", Outside::default()).unwrap();
    assert!(!discovered(&authenticators.set(), Duration::from_millis(500)).await);
    let refusal = authenticate(&authenticators, &issuer.token(json!({}))).await;
    assert_eq!(
        refusal,
        Err("oidc: authenticator not initialized".to_owned())
    );
    assert_eq!(issuer.fetches(), 0);
}

/// The names of the issuers in use.
fn issuers(authenticators: &JwtAuthenticators) -> Vec<String> {
    let set = authenticators.set();
    set.iter().map(|known| known.issuer.clone()).collect()
}

async fn eventually(what: &str, mut holds: impl AsyncFnMut() -> bool) {
    for _ in 0..1000 {
        if holds().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{what}");
}

#[tokio::test]
async fn a_reload_goes_on_until_its_issuers_are_discovered() {
    let (old, new) = (TestIssuer::start().await, TestIssuer::start().await);
    let discovery = new.documents.lock().unwrap().remove(WELL_KNOWN).unwrap();
    let path = temporary(&old.configuration(json!({})));
    let (config, authenticators) =
        AuthenticationConfig::open(&path, "https://own", Outside::default()).unwrap();
    let task = tokio::spawn(config.follow());
    let known = async |issuer: &TestIssuer| {
        let token = issuer.token(json!({}));
        matches!(authenticate(&authenticators, &token).await, Ok(Some(_)))
    };
    eventually("the first issuer is known", async || known(&old).await).await;

    std::fs::write(&path, new.configuration(json!({}))).unwrap();
    let only_new = [new.server.url.clone()];
    eventually("an issuer that is not named any more is gone", async || {
        issuers(&authenticators) == only_new
    })
    .await;
    assert!(!known(&old).await && !known(&new).await);

    // Content that is not valid does not end the attempts.
    std::fs::write(&path, "jwt: 1").unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    new.put(WELL_KNOWN, discovery);
    eventually("the new issuer is known", async || known(&new).await).await;
    task.abort();
}

/// Prefixes the user name, as a rule that tells the new settings from the old ones.
fn prefixed() -> Value {
    json!({"claimMappings": {"username": {"claim": "username", "prefix": "new:"}}})
}

#[tokio::test]
async fn new_rules_count_at_once_and_with_the_known_keys() {
    let issuer = TestIssuer::start().await;
    let path = temporary(&issuer.configuration(json!({})));
    let (config, authenticators) =
        AuthenticationConfig::open(&path, "https://own", Outside::default()).unwrap();
    assert!(discovered(&authenticators.set(), Duration::from_secs(20)).await);
    let task = tokio::spawn(config.follow());
    issuer.documents.lock().unwrap().clear();
    let asked = issuer.server.received().len();
    let good = issuer.token(json!({}));
    let named =
        async |name: &str| authenticate(&authenticators, &good).await == Ok(Some(user(name, &[])));
    assert!(named("jane").await);

    std::fs::write(&path, issuer.configuration(prefixed())).unwrap();
    eventually("the new mapping counts", async || named("new:jane").await).await;

    // An audience that is no longer accepted.
    let mut narrow: Value = serde_json::from_str(&issuer.configuration(prefixed())).unwrap();
    narrow["jwt"][0]["issuer"]["audiences"] = json!(["other-client"]);
    std::fs::write(&path, narrow.to_string()).unwrap();
    eventually("the old audience is refused", async || {
        authenticate(&authenticators, &good).await.is_err()
    })
    .await;
    let other = issuer.token(json!({"aud": "other-client"}));
    let jane = Ok(Some(user("new:jane", &[])));
    assert_eq!(authenticate(&authenticators, &other).await, jane);
    assert_eq!(issuer.server.received().len(), asked, "nothing is fetched");
    task.abort();
}

#[tokio::test]
async fn new_rules_do_not_wait_for_a_new_way_to_the_issuer() {
    let (issuer, stranger) = (TestIssuer::start().await, TestIssuer::start().await);
    let moved = "/moved/openid-configuration";
    let discovery = issuer.documents.lock().unwrap()[WELL_KNOWN].clone();
    for (field, value) in [
        ("discoveryURL", format!("{}{moved}", issuer.server.url)),
        (
            "certificateAuthority",
            stranger.server.authority_pem.clone(),
        ),
    ] {
        let path = temporary(&issuer.configuration(json!({})));
        let (config, authenticators) =
            AuthenticationConfig::open(&path, "https://own", Outside::default()).unwrap();
        assert!(discovered(&authenticators.set(), Duration::from_secs(20)).await);
        let task = tokio::spawn(config.follow());

        let mut changed: Value = serde_json::from_str(&issuer.configuration(prefixed())).unwrap();
        changed["jwt"][0]["issuer"][field] = json!(value);
        std::fs::write(&path, changed.to_string()).unwrap();
        let jane = Ok(Some(user("new:jane", &[])));
        let good = issuer.token(json!({}));
        eventually("the new mapping counts with the old keys", async || {
            authenticate(&authenticators, &good).await == jane
        })
        .await;

        // Keys that only the new way leads to are not known before it works.
        let next = PrivateKey::generate(KeyType::EcdsaP256).unwrap();
        let new = sign(&next, &issuer.claims(json!({})));
        assert!(authenticate(&authenticators, &new).await.is_err());
        if field == "discoveryURL" {
            let old = issuer.documents.lock().unwrap()["/keys"].clone();
            issuer.publish(&next);
            issuer.put(moved, discovery.clone());
            eventually("the issuer is discovered after all", async || {
                authenticate(&authenticators, &new).await == jane
            })
            .await;
            assert!(authenticate(&authenticators, &good).await.is_err());
            issuer.put("/keys", old);
        }
        task.abort();
    }
}

#[tokio::test]
async fn another_url_is_another_issuer() {
    let (old, new) = (TestIssuer::start().await, TestIssuer::start().await);
    new.documents.lock().unwrap().clear();
    let path = temporary(&old.configuration(json!({})));
    let (config, authenticators) =
        AuthenticationConfig::open(&path, "https://own", Outside::default()).unwrap();
    assert!(discovered(&authenticators.set(), Duration::from_secs(20)).await);
    let task = tokio::spawn(config.follow());
    std::fs::write(&path, new.configuration(json!({}))).unwrap();
    let only_new = [new.server.url.clone()];
    eventually("the new issuer is in place", async || {
        issuers(&authenticators) == only_new
    })
    .await;
    let known = authenticate(&authenticators, &old.token(json!({}))).await;
    assert_eq!(known, Ok(None));
    // The keys of the old issuer are good for nothing the new one is said to have issued.
    let borrowed = sign(&old.key, &new.claims(json!({})));
    let refusal = authenticate(&authenticators, &borrowed).await.unwrap_err();
    assert!(refusal.contains("not initialized"), "{refusal}");
    task.abort();
}

#[tokio::test]
async fn the_issuer_of_the_flags() {
    let issuer = TestIssuer::start().await;
    let flags = OidcFlags {
        issuer_url: Some(issuer.server.url.clone()),
        client_id: Some(AUDIENCE.to_owned()),
        ca_file: Some(temporary(&issuer.server.authority_pem)),
        username_claim: Some("username".to_owned()),
        signing_algs: Some(vec!["RS256".to_owned(), "ES256".to_owned()]),
        ..OidcFlags::default()
    };
    let open = async |flags: &OidcFlags| {
        let opened = JwtAuthenticators::from_flags(flags, "https://own", &Outside::default())
            .unwrap()
            .unwrap();
        assert!(discovered(&opened.set(), Duration::from_secs(20)).await);
        opened
    };
    let token = issuer.token(json!({}));
    let name = format!("{}#jane", issuer.server.url);
    assert_eq!(
        authenticate(&*open(&flags).await, &token).await,
        Ok(Some(user(&name, &[])))
    );
    let default_algorithm = OidcFlags {
        signing_algs: None,
        ..flags
    };
    let refusal = authenticate(&*open(&default_algorithm).await, &token).await;
    assert!(refusal.unwrap_err().contains("unsupported algorithm"));
    assert!(
        JwtAuthenticators::from_flags(&OidcFlags::default(), "https://own", &Outside::default())
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn which_tokens_are_meant_for_an_issuer() {
    let issuer = TestIssuer::start().await;
    let authenticators = issuer.authenticators(json!({})).await;
    let good = issuer.token(json!({}));
    assert!(authenticators.is_meant(&good));
    // A token that is refused may still be a secret.
    assert!(authenticators.is_meant(&issuer.token(json!({"exp": 1}))));
    assert!(authenticators.is_meant(&format!("{good}=")));
    assert!(!authenticators.is_meant(&issuer.token(json!({"iss": "https://other"}))));
    assert!(!authenticators.is_meant("opaque"));
}

#[test]
fn googles_two_names() {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let encode = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let header = encode(json!({"alg": "RS256"}));
    let claims = encode(json!({"iss": "accounts.google.com"}));
    let token = format!("{header}.{claims}.AA");
    let candidate = Candidate::parse(&token).unwrap();
    assert_eq!(candidate.issuer(), Some("https://accounts.google.com"));
}
