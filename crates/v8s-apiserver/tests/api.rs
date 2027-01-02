#![allow(clippy::unwrap_used, reason = "test code")]

//! The API over real TLS: a server on an ephemeral port, clients with certificates.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use common::{TempDir, client_config, connect, pki};
use http::header::{ACCEPT, CONTENT_TYPE};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::time::timeout;
use v8s_apiserver::admission;
use v8s_apiserver::audit::{AuditConfig, AuditLog, Policy};
use v8s_apiserver::authn::{
    AgentToken, AgentTokens, BearerToken, Binding, Chain, JoinAttempts, ObjectRef, OpenIdMetadata,
    TokenAuthenticator, TokenIssuer, TokenSpec, TokenVerifier, WebhookTokenAuthenticator,
    WebhookTokenConfig, X509,
};
use v8s_apiserver::discovery::Discovery;
use v8s_apiserver::handlers::{Api, Encodings};
use v8s_apiserver::health::HealthChecks;
use v8s_apiserver::limits::{self, RequestLimits};
use v8s_apiserver::openapi::OpenApi;
use v8s_apiserver::pki::{Identity, LeafSpec, Pki, Usage};
use v8s_apiserver::registry::node_identity::{KeyRequest, KeyRole, Verdict};
use v8s_apiserver::registry::{Registry, Tokens};
use v8s_apiserver::serve::{Limits, serve};
use v8s_apiserver::tls::{Tls, client_authorities};
use v8s_apiserver::zpages::Process;
use v8s_crypto::alg::KeyType;
use v8s_crypto::cert::key_pin;
use v8s_store::{Backend, BackendError, Batch, Config, Expect, Memory, Op, Record, Store};

const TABLE: &str = "application/json;as=Table;v=v1;g=meta.k8s.io,application/json";
const CONFIGMAPS: &str = "/api/v1/namespaces/default/configmaps";

const JOIN_TOKENS: [AgentToken<'_>; 2] = [
    AgentToken {
        id: "a1b2c3",
        secret: "q7w9e2r4t6y8u1i3",
        nodes: None,
    },
    AgentToken {
        id: "d4e5f6",
        secret: "m5n3b1v9c7x2z4l6",
        nodes: None,
    },
];

fn join_tokens() -> AgentTokens {
    let tokens = AgentTokens::default();
    tokens.accept(&JOIN_TOKENS, None);
    tokens
}

struct Server {
    address: SocketAddr,
    pki: Pki,
    /// Its client authority is one the server takes client certificates of besides its own.
    further: Pki,
    store: Store,
    registry: Registry,
    audit: PathBuf,
    _dir: TempDir,
    _stop: oneshot::Sender<()>,
}

struct Client(SendRequest<Full<Bytes>>);

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

async fn server_with(config: Config) -> Server {
    let limits = RequestLimits::default();
    server_on(Box::new(Memory::new()), config, limits).await
}

async fn server_on(backend: Box<dyn Backend>, config: Config, limits: RequestLimits) -> Server {
    server_auditing(backend, config, limits, Policy::default()).await
}

async fn server_auditing(
    backend: Box<dyn Backend>,
    config: Config,
    limits: RequestLimits,
    policy: Policy,
) -> Server {
    server_asking(backend, config, limits, policy, None).await
}

/// A server that also asks `webhook` about tokens.
async fn server_asking(
    backend: Box<dyn Backend>,
    config: Config,
    limits: RequestLimits,
    policy: Policy,
    webhook: Option<Arc<dyn TokenAuthenticator>>,
) -> Server {
    server_listening(backend, config, limits, policy, webhook, Limits::default()).await
}

async fn server_listening(
    backend: Box<dyn Backend>,
    config: Config,
    limits: RequestLimits,
    policy: Policy,
    webhook: Option<Arc<dyn TokenAuthenticator>>,
    listening: Limits,
) -> Server {
    let dir = TempDir::new();
    let pki = pki(&dir);
    let now = SystemTime::now();
    let further_dir = TempDir::new();
    let further = common::pki(&further_dir);
    let bundle = further_dir.0.join("further.crt");
    std::fs::write(&bundle, further.client_ca().trust_pem()).unwrap();
    let tls = Tls::new(
        &pki.issue_serving(now).unwrap(),
        pki.server_ca().trust(),
        pki.client_ca().trust(),
        pki.front_proxy_ca().trust(),
        &client_authorities(&bundle).unwrap(),
    )
    .unwrap();
    let store = Store::open(backend, Registry::store_config(config)).unwrap();
    let registry = Registry::new(store.clone());
    registry.bootstrap().await.unwrap();
    registry.set_admission(Arc::new(admission::Chain::new(vec![
        admission::Step::sync(admission::NamespaceLifecycle),
        admission::Step::sync(admission::PodSecurity::new(
            admission::PodSecurityConfiguration::default(),
        )),
    ])));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let issuer = "https://kubernetes.default.svc.cluster.local".to_owned();
    let authenticators = || -> Vec<Box<dyn TokenAuthenticator>> {
        let keys = pki.service_account_keys();
        let audiences = vec![issuer.clone()];
        let verifier = TokenVerifier::new(issuer.clone(), keys, audiences, registry.clone());
        let mut authenticators: Vec<Box<dyn TokenAuthenticator>> =
            vec![Box::new(verifier), Box::new(join_tokens())];
        if let Some(webhook) = &webhook {
            authenticators.push(Box::new(webhook.clone()));
        }
        authenticators
    };
    registry.set_tokens(Tokens {
        authenticators: authenticators(),
        audiences: vec![issuer.clone()],
        issuer: TokenIssuer::new(issuer.clone(), pki.service_account_signing_key()),
    });
    let served = registry.clone();
    let audit = dir.0.join("audit.log");
    let auditing = AuditConfig {
        policy,
        ..AuditConfig::new(audit.clone())
    };
    let api = Arc::new(Api {
        authenticator: Chain::new(vec![
            Box::new(X509::new(registry.clone())),
            Box::new(BearerToken::new(authenticators())),
        ]),
        authorizer: Box::new(registry.authorizer()),
        audit: Some(AuditLog::open(&auditing).unwrap()),
        discovery: Discovery::builtin(&address.to_string()),
        openapi: OpenApi::new(),
        health: HealthChecks::default(),
        aggregator: None,
        encodings: Encodings::default(),
        process: Process {
            started: now,
            flags: BTreeMap::from([("bind-address".to_owned(), "::".to_owned())]),
        },
        limits,
        join_attempts: JoinAttempts::default(),
        openid: OpenIdMetadata::new(
            &issuer,
            &format!("https://{address}/openid/v1/jwks"),
            &pki.service_account_keys(),
        )
        .unwrap(),
        registry,
        streaming: None,
        metrics: None,
        resource_metrics: None,
    });
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let stopped = async {
            let _ = stopped.await;
        };
        serve(listener, Arc::new(tls), listening, api, stopped)
            .await
            .unwrap();
    });
    Server {
        address,
        pki,
        further,
        store,
        registry: served,
        audit,
        _dir: dir,
        _stop: stop,
    }
}

async fn server() -> Server {
    server_with(Config::default()).await
}

/// The threads of a real server have a stack of twice this size.
#[test]
fn requests_leave_half_of_the_stack_free() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_stack_size(1 << 20)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let server = server().await;
        let mut client = server.admin().await;
        let created = client
            .post(CONFIGMAPS, &json!({"metadata": {"name": "a"}}))
            .await;
        assert_eq!(created.status, StatusCode::CREATED);
        let path = format!("{CONFIGMAPS}/a");
        let merge = [("content-type", "application/merge-patch+json")];
        let patch = r#"{"data": {"k": "v"}}"#;
        let patched = client.call(Method::PATCH, &path, &merge, patch).await;
        assert_eq!(patched.status, StatusCode::OK);
        let apply = [("content-type", "application/apply-patch+yaml")];
        let path = format!("{path}?fieldManager=m&force=true");
        let body = r#"{"apiVersion": "v1", "kind": "ConfigMap", "data": {"k": "w"}}"#;
        let applied = client.call(Method::PATCH, &path, &apply, body).await;
        assert_eq!(applied.status, StatusCode::OK);
        let listed = client.get(CONFIGMAPS).await;
        assert_eq!(listed.json()["items"][0]["data"]["k"], "w");

        // The deepest schemas that are taken, and deeper ones up to what JSON may nest.
        type Step = fn(Value) -> Value;
        let steps: [(&str, Value, Step); 3] = [
            (
                "negations",
                json!({"maxLength": 3}),
                |inner| json!({"not": inner}),
            ),
            (
                "lists",
                json!({"type": "string"}),
                |inner| json!({"type": "array", "items": inner}),
            ),
            (
                "maps",
                json!({"type": "string"}),
                |inner| json!({"type": "object", "additionalProperties": inner}),
            ),
        ];
        for (name, leaf, step) in steps {
            for (levels, expected) in [
                (120, StatusCode::UNPROCESSABLE_ENTITY),
                (65, StatusCode::UNPROCESSABLE_ENTITY),
                (64, StatusCode::CREATED),
            ] {
                let mut schema = (2..levels).fold(leaf.clone(), |inner, _| step(inner));
                schema
                    .as_object_mut()
                    .unwrap()
                    .entry("type")
                    .or_insert_with(|| "string".into());
                let definition = json!({
                    "metadata": {"name": format!("{name}.example.com")},
                    "spec": {
                        "group": "example.com",
                        "scope": "Namespaced",
                        "names": {"plural": name, "kind": name},
                        "versions": [{
                            "name": "v1",
                            "served": true,
                            "storage": true,
                            "schema": {"openAPIV3Schema": {
                                "type": "object",
                                "properties": {"deep": schema},
                            }},
                        }],
                    },
                });
                let path = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
                let answer = client.post(path, &definition).await;
                let told = answer.json()["message"].to_string();
                assert_eq!(answer.status, expected, "{levels} {name}: {told}");
            }
        }
    });
}

#[tokio::test]
async fn a_connection_is_proven_by_the_first_request_that_is_authenticated() {
    let server = server_with_idle_limit(Duration::from_millis(500)).await;
    let admin = Some(("admin", "system:masters"));
    let (mut admin, status) = server.first_request(admin).await;
    assert_eq!(status, StatusCode::OK);
    let (mut stranger, status) = server.first_request(None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    stranger.ended().await;
    // It has been idle for longer than the stranger.
    assert_eq!(admin.get(CONFIGMAPS).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_connection_ends_when_the_key_of_its_certificate_is_not_the_nodes() {
    let server = server_with_idle_limit(Duration::from_secs(3600)).await;
    // Its key is not the node's, or no longer.
    let removed = server.identity("system:node:n1", "system:nodes");
    let mut removed = server.connected(Some(&removed)).await;
    let refused = removed.get(CONFIGMAPS).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    removed.ended().await;
}

/// A server for clients from elsewhere, whose connections it closes after `limit` as long
/// as they have not proven who they are.
async fn server_with_idle_limit(limit: Duration) -> Server {
    let mut listening = Limits {
        unproven_idle_timeout: limit,
        ..Limits::default()
    };
    listening.connections.is_local = |_| false;
    server_listening(
        Box::new(Memory::new()),
        Config::default(),
        RequestLimits::default(),
        Policy::default(),
        None,
        listening,
    )
    .await
}

impl Server {
    fn identity(&self, name: &str, group: &str) -> Identity {
        let spec = LeafSpec {
            common_name: name,
            organization: Some(group),
            usage: Usage::Client,
            dns_names: &[],
            ip_addresses: &[],
        };
        let authority = self.pki.client_ca();
        let lifetime = Duration::from_secs(3600);
        authority
            .issue_with_key(&spec, KeyType::DEFAULT, lifetime, SystemTime::now())
            .unwrap()
    }

    /// Who the server says the bearer of a certificate of its further authority is, or the
    /// status it refuses a request with; none if it does not get as far as an answer.
    async fn further_whoami(
        &self,
        name: &str,
        group: &str,
        usage: Usage,
        issued: SystemTime,
    ) -> Option<Result<Value, StatusCode>> {
        let spec = LeafSpec {
            common_name: name,
            organization: Some(group),
            usage,
            dns_names: &[],
            ip_addresses: &[],
        };
        let hour = Duration::from_secs(3600);
        let authority = self.further.client_ca();
        let identity = authority.issue_with_key(&spec, KeyType::DEFAULT, hour, issued);
        let config = client_config(&self.pki, Some(&identity.unwrap()), &["http/1.1"]);
        let stream = connect(self.address, config).await.ok()?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .ok()?;
        tokio::spawn(connection);
        let request = Request::post("/apis/authentication.k8s.io/v1/selfsubjectreviews")
            .header("host", "localhost")
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        let response = sender.send_request(request).await.ok()?;
        let status = response.status();
        let body = response.into_body().collect().await.ok()?.to_bytes();
        Some(if status == StatusCode::CREATED {
            Ok(serde_json::from_slice::<Value>(&body).unwrap()["status"]["userInfo"].take())
        } else {
            Err(status)
        })
    }

    /// A connection authenticated as `user` in `group`; anonymous without a user.
    async fn client(&self, user: Option<(&str, &str)>) -> Client {
        let identity = user.map(|(name, group)| self.identity(name, group));
        if let (Some((name, _)), Some(identity)) = (user, &identity)
            && let Some(node) = name.strip_prefix("system:node:")
        {
            let pin = key_pin(&identity.certificate).unwrap();
            self.bind(node, &pin).await;
        }
        self.connected(identity.as_ref()).await
    }

    /// A connection of `user` and the answer to its first request. On a busy machine the
    /// server may close one before that is sent.
    async fn first_request(&self, user: Option<(&str, &str)>) -> (Client, StatusCode) {
        loop {
            let mut client = self.client(user).await;
            let request = Request::get(CONFIGMAPS)
                .header("host", "localhost")
                .body(Full::default())
                .unwrap();
            if let Ok(response) = client.0.send_request(request).await {
                let status = response.status();
                response.into_body().collect().await.unwrap();
                return (client, status);
            }
        }
    }

    /// Records a key as the node's, as the signer does before it issues a certificate.
    async fn bind(&self, node: &str, pin: &[u8]) {
        let registry = Registry::new(self.store.clone());
        let request = KeyRequest {
            node,
            role: KeyRole::Client,
            pin,
            by_node: true,
            asked: i64::MAX,
            named: false,
            dns_names: &[],
            ip_addresses: &[],
        };
        let bound = registry.node_identities().bind(&request, i64::MAX).await;
        assert_eq!(bound.unwrap(), Verdict::Fits);
    }

    async fn connected(&self, identity: Option<&Identity>) -> Client {
        let config = client_config(&self.pki, identity, &["http/1.1"]);
        let stream = connect(self.address, config).await.unwrap();
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(connection);
        Client(sender)
    }

    async fn admin(&self) -> Client {
        self.client(Some(("admin", "system:masters"))).await
    }
}

impl Client {
    /// Waits until the server has closed the connection.
    async fn ended(&mut self) {
        while self.0.ready().await.is_ok() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn send(
        &mut self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: impl Into<Bytes>,
    ) -> http::Response<Incoming> {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        self.0.ready().await.unwrap();
        self.0
            .send_request(request.body(Full::new(body.into())).unwrap())
            .await
            .unwrap()
    }

    async fn call(
        &mut self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: impl Into<Bytes>,
    ) -> Reply {
        let response = self.send(method, path, headers, body).await;
        let (parts, body) = response.into_parts();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: body.collect().await.unwrap().to_bytes(),
        }
    }

    async fn get(&mut self, path: &str) -> Reply {
        self.call(Method::GET, path, &[], "").await
    }

    async fn post(&mut self, path: &str, body: &Value) -> Reply {
        self.call(Method::POST, path, &[], body.to_string()).await
    }

    async fn put(&mut self, path: &str, body: &Value) -> Reply {
        self.call(Method::PUT, path, &[], body.to_string()).await
    }

    async fn delete(&mut self, path: &str) -> Reply {
        self.call(Method::DELETE, path, &[], "").await
    }

    /// Gives the user jane every right, but in the namespace foo only.
    async fn let_jane_rule_foo(&mut self) {
        let binding = json!({
            "metadata": {"name": "jane"},
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "cluster-admin",
            },
            "subjects": [{"kind": "User", "name": "jane"}],
        });
        let bindings = "/apis/rbac.authorization.k8s.io/v1/namespaces/foo/rolebindings";
        let bound = self.post(bindings, &binding).await;
        assert_eq!(bound.status, StatusCode::CREATED, "{:?}", bound.body);
    }

    async fn create_configmap(&mut self, name: &str, labels: &Value) -> Value {
        let body = json!({"metadata": {"name": name, "labels": labels}, "data": {"k": name}});
        let reply = self.post(CONFIGMAPS, &body).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.body);
        reply.json()
    }
}

/// Reads watch events off a streaming response, one JSON document per line.
struct Events {
    body: Incoming,
    buffer: Vec<u8>,
}

impl Events {
    fn new(response: http::Response<Incoming>) -> Self {
        assert_eq!(response.status(), StatusCode::OK);
        Self {
            body: response.into_body(),
            buffer: Vec::new(),
        }
    }

    async fn next(&mut self) -> Option<Value> {
        loop {
            if let Some(end) = self.buffer.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buffer.drain(..=end).collect();
                return Some(serde_json::from_slice(&line).unwrap());
            }
            let frame = timeout(Duration::from_secs(10), self.body.frame())
                .await
                .unwrap()?;
            if let Ok(data) = frame.unwrap().into_data() {
                self.buffer.extend_from_slice(&data);
            }
        }
    }

    async fn expect(&mut self, kind: &str, name: &str) -> Value {
        let event = self.next().await.unwrap();
        assert_eq!(event["type"], kind, "{event}");
        assert_eq!(event["object"]["metadata"]["name"], name, "{event}");
        event
    }
}

#[tokio::test]
async fn create_read_update_delete() {
    let server = server().await;
    let mut client = server.admin().await;

    let created = client.create_configmap("a", &json!({"app": "x"})).await;
    assert_eq!(created["kind"], "ConfigMap");
    assert_eq!(created["apiVersion"], "v1");
    assert_eq!(created["metadata"]["namespace"], "default");
    let path = format!("{CONFIGMAPS}/a");

    let read = client.get(&path).await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.headers[CONTENT_TYPE], "application/json");
    assert_eq!(read.json(), created);

    let again = client
        .post(CONFIGMAPS, &json!({"metadata": {"name": "a"}}))
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.json()["reason"], "AlreadyExists");

    let mut changed = created.clone();
    changed["data"]["k"] = "b".into();
    let updated = client.put(&path, &changed).await;
    assert_eq!(updated.status, StatusCode::OK);
    assert_ne!(
        updated.json()["metadata"]["resourceVersion"],
        created["metadata"]["resourceVersion"]
    );
    let stale = client.put(&path, &changed).await;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    assert_eq!(stale.json()["reason"], "Conflict");

    let merge = [("content-type", "application/merge-patch+json")];
    let patched = client
        .call(
            Method::PATCH,
            &path,
            &merge,
            r#"{"data":{"k":null,"n":"1"}}"#,
        )
        .await;
    assert_eq!(patched.status, StatusCode::OK);
    assert_eq!(patched.json()["data"], json!({"n": "1"}));
    let unknown = [("content-type", "text/plain")];
    let refused = client.call(Method::PATCH, &path, &unknown, "{}").await;
    assert_eq!(refused.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let invalid = client
        .post(CONFIGMAPS, &json!({"metadata": {"name": "Not_Valid"}}))
        .await;
    assert_eq!(invalid.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        invalid.json()["details"]["causes"][0]["field"],
        "metadata.name"
    );
    let garbage = client.call(Method::POST, CONFIGMAPS, &[], "{").await;
    assert_eq!(garbage.status, StatusCode::BAD_REQUEST);

    let deleted = client.delete(&path).await;
    assert_eq!(deleted.status, StatusCode::OK);
    assert_eq!(deleted.json()["status"], "Success");
    assert_eq!(deleted.json()["details"]["kind"], "configmaps");
    let gone = client.get(&path).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert_eq!(gone.json()["message"], "configmaps \"a\" not found");

    let nowhere = client
        .get("/apis/apps/v1/namespaces/default/nothings")
        .await;
    assert_eq!(nowhere.status, StatusCode::NOT_FOUND);
    let no_namespace = client
        .post(
            "/api/v1/namespaces/missing/configmaps",
            &json!({"metadata": {"name": "a"}}),
        )
        .await;
    assert_eq!(no_namespace.status, StatusCode::NOT_FOUND);
    assert_eq!(
        no_namespace.json()["message"],
        "namespaces \"missing\" not found"
    );
}

#[tokio::test]
async fn field_validation_and_dry_run() {
    let server = server().await;
    let mut client = server.admin().await;
    let body = json!({"metadata": {"name": "a"}, "bogus": 1});

    let warned = client.post(CONFIGMAPS, &body).await;
    assert_eq!(warned.status, StatusCode::CREATED);
    let warning = warned.headers["warning"].to_str().unwrap();
    assert_eq!(warning, r#"299 - "unknown field \"bogus\"""#);
    assert!(warned.json().get("bogus").is_none());

    let strict = client
        .post(&format!("{CONFIGMAPS}?fieldValidation=Strict"), &body)
        .await;
    assert_eq!(strict.status, StatusCode::BAD_REQUEST);
    assert!(
        strict.json()["message"]
            .as_str()
            .unwrap()
            .contains("strict decoding error")
    );

    let body = json!({"metadata": {"name": "dry"}});
    let dry = client
        .post(&format!("{CONFIGMAPS}?dryRun=All"), &body)
        .await;
    assert_eq!(dry.status, StatusCode::CREATED);
    assert!(dry.json()["metadata"]["uid"].is_string());
    assert_eq!(
        client.get(&format!("{CONFIGMAPS}/dry")).await.status,
        StatusCode::NOT_FOUND
    );
    let bad = client
        .post(&format!("{CONFIGMAPS}?dryRun=Some"), &body)
        .await;
    assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);

    let dry_delete = client.delete(&format!("{CONFIGMAPS}/a?dryRun=All")).await;
    assert_eq!(dry_delete.status, StatusCode::OK);
    assert_eq!(
        client.get(&format!("{CONFIGMAPS}/a")).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn lists_select_and_page() {
    let server = server_with(Config {
        snapshot_ttl: Duration::from_secs(2),
        ..Config::default()
    })
    .await;
    let mut client = server.admin().await;
    for index in 0..5 {
        let tier = if index % 2 == 0 { "even" } else { "odd" };
        client
            .create_configmap(&format!("cm-{index}"), &json!({"tier": tier, "own": "yes"}))
            .await;
    }
    let names = |list: &Value| -> Vec<String> {
        let items = list["items"].as_array().unwrap();
        items
            .iter()
            .map(|i| i["metadata"]["name"].as_str().unwrap().to_owned())
            .collect()
    };

    let all = client
        .get(&format!("{CONFIGMAPS}?labelSelector=own"))
        .await
        .json();
    assert_eq!(all["kind"], "ConfigMapList");
    assert_eq!(all["apiVersion"], "v1");
    assert_eq!(names(&all).len(), 5);
    assert!(
        all["metadata"]["resourceVersion"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .is_ok()
    );

    let even = client
        .get(&format!("{CONFIGMAPS}?labelSelector=tier%3Deven"))
        .await
        .json();
    assert_eq!(names(&even), ["cm-0", "cm-2", "cm-4"]);
    let one = client
        .get(&format!("{CONFIGMAPS}?fieldSelector=metadata.name%3Dcm-3"))
        .await
        .json();
    assert_eq!(names(&one), ["cm-3"]);
    let bad = client
        .get(&format!("{CONFIGMAPS}?fieldSelector=data.k%3Dx"))
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    let across = client
        .get("/api/v1/configmaps?labelSelector=own")
        .await
        .json();
    assert_eq!(names(&across).len(), 5);

    let first = client
        .get(&format!("{CONFIGMAPS}?labelSelector=own&limit=2"))
        .await
        .json();
    assert_eq!(names(&first), ["cm-0", "cm-1"]);
    assert_eq!(first["metadata"]["remainingItemCount"], Value::Null);
    let unselected = client.get(&format!("{CONFIGMAPS}?limit=2")).await.json();
    assert!(
        unselected["metadata"]["remainingItemCount"]
            .as_u64()
            .unwrap()
            >= 3
    );
    let token = first["metadata"]["continue"].as_str().unwrap();
    client
        .create_configmap("cm-1a", &json!({"own": "yes"}))
        .await;
    let second = client
        .get(&format!(
            "{CONFIGMAPS}?labelSelector=own&limit=2&continue={token}"
        ))
        .await
        .json();
    assert_eq!(names(&second), ["cm-2", "cm-3"]);
    assert_eq!(
        second["metadata"]["resourceVersion"],
        first["metadata"]["resourceVersion"]
    );

    // The snapshot behind the token expires; the answer carries a token that still works.
    tokio::time::sleep(Duration::from_millis(2200)).await;
    for index in 0..3 {
        client
            .create_configmap(&format!("later-{index}"), &json!({}))
            .await;
    }
    let token = second["metadata"]["continue"].as_str().unwrap();
    let expired = client
        .get(&format!(
            "{CONFIGMAPS}?labelSelector=own&limit=2&continue={token}"
        ))
        .await;
    if expired.status == StatusCode::GONE {
        let status = expired.json();
        assert_eq!(status["reason"], "Expired");
        let fresh = status["metadata"]["continue"].as_str().unwrap();
        let resumed = client
            .get(&format!(
                "{CONFIGMAPS}?labelSelector=own&limit=2&continue={fresh}"
            ))
            .await;
        assert_eq!(resumed.status, StatusCode::OK);
        assert_eq!(names(&resumed.json()), ["cm-4"]);
    } else {
        assert_eq!(names(&expired.json()), ["cm-4"]);
    }
}

#[tokio::test]
async fn watch_delivers_changes_in_order() {
    let server = server().await;
    let mut client = server.admin().await;
    let mut watcher = server.admin().await;
    client.create_configmap("before", &json!({"w": "1"})).await;
    let list = client
        .get(&format!("{CONFIGMAPS}?labelSelector=w"))
        .await
        .json();
    let revision = list["metadata"]["resourceVersion"].as_str().unwrap();

    let path = format!("{CONFIGMAPS}?watch=1&labelSelector=w&resourceVersion={revision}");
    let response = watcher.send(Method::GET, &path, &[], "").await;
    assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
    let mut events = Events::new(response);

    let created = client.create_configmap("a", &json!({"w": "1"})).await;
    client.create_configmap("unrelated", &json!({})).await;
    let mut changed = created.clone();
    changed["data"]["k"] = "2".into();
    client.put(&format!("{CONFIGMAPS}/a"), &changed).await;
    changed = client.get(&format!("{CONFIGMAPS}/a")).await.json();
    changed["metadata"]["labels"] = json!({});
    client.put(&format!("{CONFIGMAPS}/a"), &changed).await;
    client.delete(&format!("{CONFIGMAPS}/before")).await;

    let added = events.expect("ADDED", "a").await;
    assert_eq!(added["object"], created);
    let modified = events.expect("MODIFIED", "a").await;
    assert_eq!(modified["object"]["data"]["k"], "2");
    // Leaving the selection reads as a deletion.
    events.expect("DELETED", "a").await;
    events.expect("DELETED", "before").await;

    // Without a resource version the watch starts with what exists.
    let mut second = server.admin().await;
    let mut initial = Events::new(
        second
            .send(
                Method::GET,
                &format!("{CONFIGMAPS}?watch=true&fieldSelector=metadata.name%3Da"),
                &[],
                "",
            )
            .await,
    );
    initial.expect("ADDED", "a").await;

    let mut tables = server.admin().await;
    let path = format!("{CONFIGMAPS}?watch=true&fieldSelector=metadata.name%3Dt");
    let mut rows = Events::new(
        tables
            .send(Method::GET, &path, &[("accept", TABLE)], "")
            .await,
    );
    client.create_configmap("t", &json!({})).await;
    let row = rows.next().await.unwrap();
    assert_eq!(row["type"], "ADDED");
    assert_eq!(row["object"]["kind"], "Table");
    assert_eq!(row["object"]["rows"][0]["cells"][0], "t");

    let mut timed = server.admin().await;
    let path = format!("{CONFIGMAPS}?watch=true&timeoutSeconds=1&resourceVersion={revision}0000");
    let too_new = timed.call(Method::GET, &path, &[], "").await;
    assert_ne!(too_new.status, StatusCode::OK);
    let path = format!("{CONFIGMAPS}?watch=true&timeoutSeconds=1");
    let ended = timed.call(Method::GET, &path, &[], "");
    assert_eq!(
        timeout(Duration::from_secs(5), ended).await.unwrap().status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_watch_granted_for_one_name_shows_no_other_object() {
    let server = server().await;
    let mut admin = server.admin().await;
    let mut eve = server.client(Some(("eve", "devs"))).await;
    let secrets = "/api/v1/namespaces/default/secrets";
    for name in ["hers", "theirs"] {
        let secret = json!({"metadata": {"name": name}, "type": "Opaque"});
        let created = admin.post(secrets, &secret).await;
        assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    }
    let rbac = "/apis/rbac.authorization.k8s.io/v1/namespaces/default";
    let role = json!({
        "metadata": {"name": "watches-hers"},
        "rules": [{
            "apiGroups": [""], "resources": ["secrets"],
            "resourceNames": ["hers"], "verbs": ["watch"],
        }],
    });
    let created = admin.post(&format!("{rbac}/roles"), &role).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let grant = json!({
        "metadata": {"name": "eve-watches-hers"},
        "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "watches-hers",
        },
        "subjects": [{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": "eve"}],
    });
    let created = admin.post(&format!("{rbac}/rolebindings"), &grant).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);

    let watch = format!("{secrets}?watch=true&timeoutSeconds=1");
    for away in ["type%3DOpaque", "metadata.name%3Dtheirs"] {
        let refused = eve.get(&format!("{watch}&fieldSelector={away}")).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{away}");
    }
    let named = format!("{watch}&fieldSelector=metadata.name%3Dhers");
    let mut events = Events::new(eve.send(Method::GET, &named, &[], "").await);
    events.expect("ADDED", "hers").await;
    assert_eq!(events.next().await, None);
}

/// A server that follows the store's leader and is one write behind it until it asks
/// whether it is up to date.
async fn follower() -> Server {
    let server = server().await;
    let store = server.store.clone();
    let behind = Arc::new(AtomicBool::new(true));
    server.store.barrier(Arc::new(move || {
        let store = store.clone();
        let catches_up = behind.swap(false, Ordering::SeqCst);
        Box::pin(async move {
            if catches_up {
                let value = json!({
                    "kind": "ConfigMap",
                    "apiVersion": "v1",
                    "metadata": {"name": "late", "namespace": "default"},
                });
                let write = Op::Put {
                    key: Bytes::from_static(b"/core/configmaps/default/late"),
                    value: value.to_string().into(),
                    revision_at: None,
                    expect: Expect::Any,
                    ttl: None,
                };
                store.commit(vec![write]).await?;
            }
            Ok(())
        })
    }));
    server
}

#[tokio::test]
async fn a_follower_answers_current_reads_with_what_was_acknowledged_before_them() {
    let watch_list = "sendInitialEvents=true&resourceVersionMatch=NotOlderThan";
    for query in [
        "watch=1&timeoutSeconds=1".to_owned(),
        format!("watch=1&timeoutSeconds=1&allowWatchBookmarks=true&{watch_list}"),
    ] {
        let server = follower().await;
        let mut client = server.admin().await;
        let path = format!("{CONFIGMAPS}?{query}");
        let mut events = Events::new(client.send(Method::GET, &path, &[], "").await);
        events.expect("ADDED", "late").await;
    }

    let server = follower().await;
    let seen_elsewhere = server.store.revision() + 1;
    let mut client = server.admin().await;
    let path = format!("{CONFIGMAPS}?resourceVersion={seen_elsewhere}");
    let list = client.get(&path).await;
    assert_eq!(list.status, StatusCode::OK, "{:?}", list.body);
    assert_eq!(list.json()["items"][0]["metadata"]["name"], "late");

    let server = follower().await;
    let seen_elsewhere = server.store.revision() + 1;
    let mut client = server.admin().await;
    let path = format!("{CONFIGMAPS}/late?resourceVersion={seen_elsewhere}");
    assert_eq!(client.get(&path).await.status, StatusCode::OK);
    let never = format!("{CONFIGMAPS}/late?resourceVersion={seen_elsewhere}0000");
    let refused = client.get(&never).await;
    assert_eq!(refused.status, StatusCode::GATEWAY_TIMEOUT);
}

#[tokio::test]
async fn an_object_that_cannot_be_read_is_deleted_by_who_may() {
    let server = server().await;
    let mut admin = server.admin().await;
    let mut eve = server.client(Some(("eve", "devs"))).await;
    let rbac = "/apis/rbac.authorization.k8s.io/v1/namespaces/default";
    let role = json!({
        "metadata": {"name": "deletes"},
        "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["delete"]}],
    });
    admin.post(&format!("{rbac}/roles"), &role).await;
    let grant = json!({
        "metadata": {"name": "eve-deletes"},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "deletes"},
        "subjects": [{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": "eve"}],
    });
    let bound = admin.post(&format!("{rbac}/rolebindings"), &grant).await;
    assert_eq!(bound.status, StatusCode::CREATED, "{:?}", bound.body);

    let write = Op::Put {
        key: Bytes::from_static(b"/core/configmaps/default/broken"),
        value: Bytes::from_static(b"{\"metadata\":{\"name\":"),
        revision_at: None,
        expect: Expect::Any,
        ttl: None,
    };
    let broken_at = server.store.commit(vec![write]).await.unwrap();
    let watch = format!("{CONFIGMAPS}?watch=1&timeoutSeconds=2&resourceVersion={broken_at}");
    let mut watcher = server.admin().await;
    let mut events = Events::new(watcher.send(Method::GET, &watch, &[], "").await);
    let path = format!("{CONFIGMAPS}/broken");
    assert_eq!(
        admin.delete(&path).await.status,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    let unread = format!("{path}?ignoreStoreReadErrorWithClusterBreakingPotential=true");
    let refused = eve.delete(&unread).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let message = refused.json()["message"].as_str().unwrap().to_owned();
    assert!(message.contains("unsafe-delete-ignore-read-errors"));
    let event = server.audited(&unread).await;
    let attempted = "apiserver.k8s.io/unsafe-delete-ignore-read-error";
    assert_eq!(event["annotations"][attempted], "");

    let dry = admin.delete(&format!("{unread}&dryRun=All")).await;
    assert_eq!(dry.status, StatusCode::OK);
    let deleted = admin.delete(&unread).await;
    assert_eq!(deleted.status, StatusCode::OK, "{:?}", deleted.body);
    assert_eq!(deleted.json()["status"], "Success");
    events.expect("DELETED", "broken").await;
    assert_eq!(admin.delete(&unread).await.status, StatusCode::NOT_FOUND);

    admin.create_configmap("whole", &json!({})).await;
    let whole = unread.replace("broken", "whole");
    assert_eq!(admin.delete(&whole).await.status, StatusCode::CONFLICT);
    assert_eq!(
        admin.get(&format!("{CONFIGMAPS}/whole")).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn the_server_tells_who_may_know_about_itself_and_its_requests() {
    let server = server().await;
    let mut admin = server.admin().await;
    let mut eve = server.client(Some(("eve", "nobodies"))).await;
    let dump = "/debug/api_priority_and_fairness";
    for (path, tells) in [
        ("/statusz".to_owned(), "\napiserver statusz\n"),
        ("/flagz".to_owned(), "\nbind-address=::\n"),
        (format!("{dump}/dump_priority_levels"), "\ncatch-all, "),
        (format!("{dump}/dump_queues"), "PriorityLevelName, "),
        (
            format!("{dump}/dump_requests?includeRequestDetails=1"),
            "/dump_requests, ",
        ),
    ] {
        let reply = admin.get(&path).await;
        assert_eq!(reply.status, StatusCode::OK, "{path}");
        let page = String::from_utf8(reply.body.to_vec()).unwrap();
        assert!(page.contains(tells), "{page}");
        assert_eq!(eve.get(&path).await.status, StatusCode::FORBIDDEN);
    }
    let accept = [(
        "accept",
        "application/json;v=v1beta1;g=config.k8s.io;as=Statusz",
    )];
    let reply = admin.call(Method::GET, "/statusz", &accept, "").await;
    assert_eq!(reply.json()["kind"], "Statusz");
}

#[tokio::test]
async fn only_a_watch_list_is_compressed() {
    let server = server().await;
    let gzip = [("accept-encoding", "gzip")];
    let watch = format!("{CONFIGMAPS}?watch=1&timeoutSeconds=1&allowWatchBookmarks=true");
    let list = format!("{watch}&sendInitialEvents=true&resourceVersionMatch=NotOlderThan");
    for (path, headers, encoding) in [
        (&list, &gzip[..], Some("gzip")),
        (&list, &[], None),
        (&watch, &gzip, None),
    ] {
        let mut client = server.admin().await;
        let reply = client.call(Method::GET, path, headers, "").await;
        assert_eq!(reply.status, StatusCode::OK);
        let found = reply.headers.get("content-encoding");
        assert_eq!(found.map(|v| v.to_str().unwrap()), encoding, "{path}");
    }
}

/// Reads a compressed stream as Go does: data is returned at a flush, or once the header of
/// the next member follows the end of its own.
struct AsGo {
    body: Incoming,
    unread: Vec<u8>,
    withheld: Vec<u8>,
    returned: Vec<u8>,
    in_member: bool,
}

impl AsGo {
    /// Takes `len` bytes of the response.
    async fn read(&mut self, len: usize) -> Vec<u8> {
        while self.unread.len() < len {
            let frame = self.body.frame().await.unwrap().unwrap();
            self.unread.extend(frame.into_data().unwrap());
        }
        self.unread.drain(..len).collect()
    }

    /// The next event, which has to be returned although nothing follows it.
    async fn next(&mut self) -> Value {
        let next = async {
            loop {
                if let Some(end) = self.returned.iter().position(|b| *b == b'\n') {
                    let line: Vec<u8> = self.returned.drain(..=end).collect();
                    return serde_json::from_slice(&line).unwrap();
                }
                self.step().await;
            }
        };
        // Nothing else is sent before the bookmark that comes after a minute.
        let next = timeout(Duration::from_secs(20), next).await;
        next.unwrap_or_else(|_| panic!("an event is held back until the next one"))
    }

    async fn step(&mut self) {
        if !self.in_member {
            assert_eq!(self.read(10).await[..3], [0x1f, 0x8b, 8]);
            self.in_member = true;
            self.returned.append(&mut self.withheld);
        }
        let kind = self.read(1).await[0];
        if kind == 3 {
            assert_eq!(self.read(1).await, [0]);
        } else {
            // Events as short as these are stored.
            assert!(kind < 2, "a compressed block");
            let sizes = self.read(4).await;
            let len = usize::from(u16::from_le_bytes([sizes[0], sizes[1]]));
            let data = self.read(len).await;
            self.withheld.extend(data);
            if kind == 0 && len == 0 {
                self.returned.append(&mut self.withheld);
            }
        }
        if kind & 1 == 1 {
            self.read(8).await;
            self.in_member = false;
        }
    }
}

#[tokio::test]
async fn no_event_of_a_compressed_watch_list_waits_for_the_next() {
    let server = server().await;
    let mut client = server.admin().await;
    client.create_configmap("a", &json!({})).await;
    let mut other = server.admin().await;
    let (stop, mut stopped) = oneshot::channel::<()>();
    let others = tokio::spawn(async move {
        for n in 0.. {
            if stopped.try_recv() != Err(oneshot::error::TryRecvError::Empty) {
                return;
            }
            other
                .create_configmap(&format!("other-{n}"), &json!({}))
                .await;
        }
    });

    let identity = server.identity("admin", "system:masters");
    let config = client_config(&server.pki, Some(&identity), &["h2"]);
    let stream = connect(server.address, config).await.unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(connection);
    let address = server.address;
    let request = Request::get(format!(
        "https://{address}{CONFIGMAPS}?watch=1&timeoutSeconds=60&allowWatchBookmarks=true\
         &sendInitialEvents=true&resourceVersionMatch=NotOlderThan\
         &fieldSelector=metadata.name%3Da"
    ))
    .header("accept-encoding", "gzip")
    .body(Full::<Bytes>::default())
    .unwrap();
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(response.headers()["content-encoding"], "gzip");
    let mut events = AsGo {
        body: response.into_body(),
        unread: Vec::new(),
        withheld: Vec::new(),
        returned: Vec::new(),
        in_member: false,
    };
    assert_eq!(events.next().await["type"], "ADDED");
    let bookmark = events.next().await;
    assert_eq!(bookmark["type"], "BOOKMARK");
    let end = &bookmark["object"]["metadata"]["annotations"]["k8s.io/initial-events-end"];
    assert_eq!(end, "true");
    client.delete(&format!("{CONFIGMAPS}/a")).await;
    let deleted = events.next().await;
    assert_eq!(deleted["type"], "DELETED");
    assert_eq!(deleted["object"]["metadata"]["name"], "a");
    drop(stop);
    others.await.unwrap();
}

#[tokio::test]
async fn a_list_says_which_share_of_the_collection_it_is() {
    let server = server().await;
    let mut client = server.admin().await;
    client.create_configmap("a", &json!({})).await;
    let selector = "shardRange(object.metadata.uid, '0x0000000000000000', '0x10000000000000000')";
    let written = selector.replace(' ', "%20").replace('\'', "%27");
    let path = format!("{CONFIGMAPS}?shardSelector={written}");
    let list = client.get(&path).await.json();
    assert_eq!(list["metadata"]["shardInfo"]["selector"], selector);
    assert_eq!(list["items"][0]["metadata"]["name"], "a");
    let whole = client.get(CONFIGMAPS).await.json();
    assert!(whole["metadata"].get("shardInfo").is_none());
    let table = [("accept", TABLE)];
    let table = client.call(Method::GET, &path, &table, "").await.json();
    assert_eq!(table["metadata"]["shardInfo"]["selector"], selector);
    let refused = client
        .get(&format!("{CONFIGMAPS}?shardSelector=metadata.uid"))
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    let message = refused.json()["message"].as_str().unwrap().to_owned();
    assert!(message.starts_with("invalid shard selector: "), "{message}");
}

#[tokio::test]
async fn a_watch_timeout_beyond_any_deadline_is_clamped() {
    let server = server().await;
    let mut client = server.admin().await;
    let mut watcher = server.admin().await;
    let path = format!("{CONFIGMAPS}?watch=1&timeoutSeconds=9223372036854775807");
    let response = watcher.send(Method::GET, &path, &[], "").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        client.call(Method::GET, CONFIGMAPS, &[], "").await.status,
        StatusCode::OK
    );
}

impl Server {
    /// The audit event of the request to `uri`, once the log's writer has written it.
    async fn audited(&self, uri: &str) -> Value {
        self.audit_event(uri, |_| true).await
    }

    /// The first audit event of the requests to `uri` that `is_it`.
    async fn audit_event(&self, uri: &str, is_it: impl Fn(&Value) -> bool) -> Value {
        for _ in 0..200 {
            let written = std::fs::read_to_string(&self.audit).unwrap_or_default();
            let event = written
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .find(|event| event["requestURI"] == uri && is_it(event));
            if let Some(event) = event {
                return event;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no audit event for {uri}");
    }
}

#[tokio::test]
async fn what_admission_notes_is_in_the_audit_record() {
    let server = server().await;
    let mut client = server.admin().await;
    let namespace = json!({"metadata": {"name": "strict", "labels": {
        "pod-security.kubernetes.io/enforce": "baseline",
        "pod-security.kubernetes.io/audit": "restricted",
        "pod-security.kubernetes.io/warn": "restricted",
    }}});
    let made = client.post("/api/v1/namespaces", &namespace).await;
    assert_eq!(made.status, StatusCode::CREATED);
    let pods = "/api/v1/namespaces/strict/pods";
    let pod = |host_network: bool| {
        json!({"metadata": {"name": "p"}, "spec": {
            "hostNetwork": host_network,
            "containers": [{"name": "c", "image": "example.com/c"}],
        }})
    };
    let refused = format!("{pods}?refused");
    let allowed = format!("{pods}?allowed");
    for (path, host_network, code) in [
        (&refused, true, StatusCode::FORBIDDEN),
        (&allowed, false, StatusCode::CREATED),
    ] {
        let reply = client.post(path, &pod(host_network)).await;
        assert_eq!(reply.status, code, "{:?}", reply.body);
        let event = server.audited(path).await;
        assert_eq!(event["responseStatus"]["code"], code.as_u16());
        let annotations = &event["annotations"];
        assert_eq!(
            annotations["pod-security.kubernetes.io/enforce-policy"],
            "baseline:latest"
        );
        let violations = &annotations["pod-security.kubernetes.io/audit-violations"];
        assert!(
            violations
                .as_str()
                .is_some_and(|text| text.starts_with("would violate PodSecurity")),
            "{annotations}"
        );
    }
}

/// A store backend that does not come back from a write while `stall` is set.
#[derive(Default)]
struct Stalling {
    inner: Memory,
    stall: Arc<AtomicBool>,
}

impl Backend for Stalling {
    fn load(&mut self, sink: &mut dyn FnMut(Record)) -> Result<u64, BackendError> {
        self.inner.load(sink)
    }

    fn apply(&mut self, batch: &Batch) -> Result<(), BackendError> {
        while self.stall.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        self.inner.apply(batch)
    }

    fn replace(
        &mut self,
        ceiling: u64,
        position: v8s_store::Position,
        next: &mut dyn FnMut() -> Result<Option<Record>, BackendError>,
    ) -> Result<(), BackendError> {
        self.inner.replace(ceiling, position, next)
    }

    fn position(&mut self) -> Result<v8s_store::Position, BackendError> {
        self.inner.position()
    }

    fn sync(&mut self) -> Result<(), BackendError> {
        self.inner.sync()
    }
}

#[tokio::test]
async fn a_write_the_store_does_not_answer_times_out_and_frees_its_slot() {
    let stall = Arc::new(AtomicBool::new(false));
    let backend = Stalling {
        stall: stall.clone(),
        ..Stalling::default()
    };
    let limits = RequestLimits::new(&limits::Config {
        max_mutating_requests_inflight: 1,
        request_timeout: Duration::from_millis(300),
        ..limits::Config::default()
    });
    let server = server_on(Box::new(backend), Config::default(), limits).await;
    let mut client = server.admin().await;

    stall.store(true, Ordering::SeqCst);
    for name in ["stuck-1", "stuck-2"] {
        // The one slot for writes is free again once the first is answered: the second
        // is taken on and not refused as one too many.
        let object = json!({"metadata": {"name": name}});
        let mut late = client.post(CONFIGMAPS, &object).await;
        // The slot is freed when the write learns that its client was answered, which
        // is a moment after the client has its answer.
        for _ in 0..100 {
            if late.status != StatusCode::TOO_MANY_REQUESTS {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            late = client.post(CONFIGMAPS, &object).await;
        }
        assert_eq!(late.status, StatusCode::GATEWAY_TIMEOUT, "{:?}", late.body);
        let status = late.json();
        assert_eq!(status["reason"], "Timeout");
        assert_eq!(
            status["message"],
            "Timeout: request did not complete within the allotted timeout"
        );
    }
    let timed_out = |event: &Value| event["responseStatus"]["code"] == 504;
    server.audit_event(CONFIGMAPS, timed_out).await;

    // Neither write was given up: both are there once the store answers again.
    stall.store(false, Ordering::SeqCst);
    for name in ["stuck-1", "stuck-2"] {
        let mut found = StatusCode::GATEWAY_TIMEOUT;
        for _ in 0..200 {
            found = client.get(&format!("{CONFIGMAPS}/{name}")).await.status;
            if found == StatusCode::OK {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(found, StatusCode::OK, "{name}");
    }
}

#[tokio::test]
async fn a_node_renews_its_lease_while_others_never_finish_their_bodies() {
    // The least memory for bodies there is: 16 of these requests take that for small ones.
    let limits = RequestLimits::new(&limits::Config {
        max_buffered_body_bytes: 0,
        ..limits::Config::default()
    });
    let server = server_on(Box::new(Memory::new()), Config::default(), limits).await;
    let namespace = json!({"metadata": {"name": "kube-node-lease"}});
    let mut admin = server.admin().await;
    let made = admin.post("/api/v1/namespaces", &namespace).await.status;
    assert!([StatusCode::CREATED, StatusCode::CONFLICT].contains(&made));
    let mut node = server
        .client(Some(("system:node:n1", "system:nodes")))
        .await;

    let mut stalled = Vec::new();
    for user in ["jane", "joe"] {
        let identity = server.identity(user, "devs");
        for _ in 0..10 {
            let config = client_config(&server.pki, Some(&identity), &["http/1.1"]);
            let mut stream = connect(server.address, config).await.unwrap();
            let head = "POST /apis/authorization.k8s.io/v1/selfsubjectaccessreviews HTTP/1.1\r\n\
                        host: localhost\r\ncontent-type: application/json\r\n\
                        content-length: 65535\r\nexpect: 100-continue\r\n\r\n";
            stream.write_all(head.as_bytes()).await.unwrap();
            // The server asks for the body when it starts to read it.
            let mut go_on = [0; "HTTP/1.1 100 Continue\r\n\r\n".len()];
            stream.read_exact(&mut go_on).await.unwrap();
            assert!(go_on.starts_with(b"HTTP/1.1 100"));
            stream.write_all(&[b' '; 65_534]).await.unwrap();
            stream.flush().await.unwrap();
            stalled.push(stream);
        }
    }

    let leases = "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases";
    let lease = json!({
        "metadata": {"name": "n1"},
        "spec": {"holderIdentity": "n1", "leaseDurationSeconds": 40},
    });
    let renewed = node.post(leases, &lease).await;
    assert_eq!(renewed.status, StatusCode::CREATED, "{:?}", renewed.body);
}

#[tokio::test]
async fn nobody_waits_for_who_leaves_answers_unread() {
    // The least memory for objects there is.
    let limits = RequestLimits::new(&limits::Config {
        max_decoded_bytes: 0,
        ..limits::Config::default()
    });
    let server = server_on(Box::new(Memory::new()), Config::default(), limits).await;
    let mut admin = server.admin().await;
    let large = "x".repeat(900_000);
    for i in 0..6 {
        let object = json!({"metadata": {"name": format!("large-{i}")}, "data": {"k": large}});
        let made = admin.post(CONFIGMAPS, &object).await;
        assert_eq!(made.status, StatusCode::CREATED, "{:?}", made.body);
    }

    let mut unread = Vec::new();
    for user in ["jane", "joe"] {
        let grant = json!({
            "metadata": {"name": user},
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "cluster-admin",
            },
            "subjects": [{"kind": "User", "name": user}],
        });
        let bindings = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings";
        let bound = admin.post(bindings, &grant).await;
        assert_eq!(bound.status, StatusCode::CREATED, "{:?}", bound.body);
        for _ in 0..4 {
            let mut reader = server.client(Some((user, "devs"))).await;
            let accept = [("accept", PROTOBUF)];
            let answer = reader.send(Method::GET, CONFIGMAPS, &accept, "").await;
            assert_eq!(answer.status(), StatusCode::OK);
            unread.push((reader, answer));
        }
    }

    let object = json!({"metadata": {"name": "after"}, "data": {"k": large}});
    let made = admin.post(CONFIGMAPS, &object).await;
    assert_eq!(made.status, StatusCode::CREATED, "{:?}", made.body);
    let accept = [("accept", PROTOBUF)];
    let listed = admin.call(Method::GET, CONFIGMAPS, &accept, "").await;
    assert!(listed.body.len() > 7 * large.len());
    let mut node = server
        .client(Some(("system:node:n1", "system:nodes")))
        .await;
    let services = node
        .call(Method::GET, "/api/v1/services", &accept, "")
        .await;
    assert_eq!(services.status, StatusCode::OK, "{:?}", services.body);
}

#[tokio::test]
async fn the_watches_of_clients_leave_room_for_those_of_nodes_and_of_the_server() {
    let limits = RequestLimits::new(&limits::Config {
        watches: limits::Watches {
            of_nodes: 1,
            of_others: 2,
        },
        ..limits::Config::default()
    });
    // The store has a place for each watch of a client and none to spare.
    let config = Config {
        max_watchers: 3,
        ..Config::default()
    };
    let server = server_on(Box::new(Memory::new()), config, limits).await;
    let watch = format!("{CONFIGMAPS}?watch=true");
    let mut held = Vec::new();
    for _ in 0..2 {
        let mut admin = server.admin().await;
        let events = Events::new(admin.send(Method::GET, &watch, &[], "").await);
        held.push((admin, events));
    }
    let refused = server.admin().await.get(&watch).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.json()["message"], "too many watches");

    let mut node = server
        .client(Some(("system:node:n1", "system:nodes")))
        .await;
    let services = node
        .send(Method::GET, "/api/v1/services?watch=true", &[], "")
        .await;
    assert_eq!(services.status(), StatusCode::OK);

    // The node authorizer follows the pods all the same.
    let mut admin = server.admin().await;
    let mut node = server
        .client(Some(("system:node:n1", "system:nodes")))
        .await;
    for (name, seen) in [("a", 0), ("b", 1)] {
        assert_eq!(server.store.watchers_of(b"/core/pods/default/a"), seen);
        let pod = json!({
            "metadata": {"name": name},
            "spec": {
                "nodeName": "n1",
                "volumes": [{"name": "v", "secret": {"secretName": name}}],
                "containers": [{"name": "c", "image": "web:1"}],
            },
        });
        let made = admin.post("/api/v1/namespaces/default/pods", &pod).await;
        assert_eq!(made.status, StatusCode::CREATED, "{:?}", made.body);
        let secret = format!("/api/v1/namespaces/default/secrets/{name}");
        assert_eq!(node.get(&secret).await.status, StatusCode::NOT_FOUND);
    }

    // More than a store takes by itself.
    let own: Vec<_> = (0..=Config::default().max_watchers)
        .map(|_| server.store.watch(Bytes::new(), server.store.revision()))
        .collect();
    assert!(own.iter().all(Result::is_ok));
    drop(own);

    // Who has the most makes room for who has none.
    let mut admin = server.admin().await;
    let namespace = json!({"metadata": {"name": "foo"}});
    let made = admin.post("/api/v1/namespaces", &namespace).await;
    assert_eq!(made.status, StatusCode::CREATED, "{:?}", made.body);
    admin.let_jane_rule_foo().await;
    let mut jane = server.client(Some(("jane", "devs"))).await;
    let foo = "/api/v1/namespaces/foo/configmaps?watch=true";
    let hers = jane.send(Method::GET, foo, &[], "").await;
    assert_eq!(hers.status(), StatusCode::OK);
    let (_, newest) = &mut held[1];
    while newest.next().await.is_some() {}
}

/// A server whose audit policy has these rules.
async fn server_with_audit_rules(rules: &str) -> Server {
    let text = format!("apiVersion: audit.k8s.io/v1\nkind: Policy\n{rules}");
    let policy = Policy::parse(text.as_bytes()).unwrap();
    let backend = Box::new(Memory::new());
    server_auditing(backend, Config::default(), RequestLimits::default(), policy).await
}

#[tokio::test]
async fn the_audit_policy_says_what_is_recorded() {
    let server = server_with_audit_rules(
        "omitManagedFields: true\n\
         rules:\n\
         - {level: None, verbs: [list]}\n\
         - {level: Metadata, resources: [{resources: [secrets]}]}\n\
         - {level: Request, verbs: [delete, patch]}\n\
         - {level: RequestResponse, omitStages: [RequestReceived]}\n",
    )
    .await;
    let mut client = server.admin().await;
    client.get(CONFIGMAPS).await;
    client.create_configmap("a", &json!({})).await;
    let path = format!("{CONFIGMAPS}/a");
    client.get(&path).await;
    let merge = [("content-type", "application/merge-patch+json")];
    let patch = r#"{"data":{"n":"1"}}"#;
    client.call(Method::PATCH, &path, &merge, patch).await;
    let secrets = "/api/v1/namespaces/default/secrets";
    let secret = json!({"metadata": {"name": "s"}, "stringData": {"password": "hunter2"}});
    client.post(secrets, &secret).await;

    let created = server.audited(CONFIGMAPS).await;
    assert_eq!(created["verb"], "create", "the list is not recorded");
    assert_eq!(created["level"], "RequestResponse");
    assert_eq!(created["objectRef"]["name"], "a");
    assert_eq!(created["requestObject"]["data"]["k"], "a");
    let answer = &created["responseObject"];
    assert_eq!(answer["metadata"]["name"], "a");
    assert!(answer["metadata"]["uid"].is_string());
    assert!(answer["metadata"].get("managedFields").is_none());
    let annotations = &created["annotations"];
    assert_eq!(annotations["authorization.k8s.io/decision"], "allow");

    let is = |verb: &'static str, stage: &'static str| {
        move |event: &Value| event["verb"] == verb && event["stage"] == stage
    };
    let read = server
        .audit_event(&path, is("get", "ResponseComplete"))
        .await;
    assert_eq!(read["responseObject"]["data"]["k"], "a");
    assert!(read.get("requestObject").is_none());
    let received = server.audit_event(&path, is("patch", "RequestReceived"));
    let received = received.await;
    assert!(received.get("responseStatus").is_none());
    let patched = server.audit_event(&path, is("patch", "ResponseComplete"));
    let patched = patched.await;
    assert_eq!(patched["requestObject"], json!({"data": {"n": "1"}}));
    assert!(patched.get("responseObject").is_none());
    assert_eq!(patched["auditID"], received["auditID"]);

    let hidden = is("create", "ResponseComplete");
    let hidden = server.audit_event(secrets, hidden).await;
    assert_eq!(hidden["objectRef"]["name"], "s");
    let written = std::fs::read_to_string(&server.audit).unwrap();
    assert!(!written.contains("hunter2") && !written.contains("aHVudGVyMg"));
}

#[tokio::test]
async fn a_protobuf_answer_and_a_large_one_are_recorded_as_what_they_are() {
    let server = server_with_audit_rules("rules: [{level: RequestResponse}]").await;
    let mut client = server.admin().await;
    client.create_configmap("a", &json!({})).await;
    let path = format!("{CONFIGMAPS}/a");
    let protobuf = [
        ("accept", "application/vnd.kubernetes.protobuf"),
        ("accept-encoding", "gzip"),
    ];
    client.call(Method::GET, &path, &protobuf, "").await;
    let complete = |event: &Value| event["stage"] == "ResponseComplete";
    let event = server.audit_event(&path, complete).await;
    assert_eq!(event["responseObject"]["kind"], "ConfigMap");
    assert_eq!(event["responseObject"]["data"]["k"], "a");

    for name in ["b", "c"] {
        let object = json!({"metadata": {"name": name}, "data": {"k": "x".repeat(700_000)}});
        assert_eq!(
            client.post(CONFIGMAPS, &object).await.status,
            StatusCode::CREATED
        );
    }
    let listed = format!("{CONFIGMAPS}?limit=100");
    assert_eq!(client.get(&listed).await.status, StatusCode::OK);
    let event = server.audit_event(&listed, complete).await;
    assert!(event.get("responseObject").is_none());
    assert_eq!(event["annotations"]["audit.k8s.io/truncated"], "true");
}

#[tokio::test]
async fn a_watch_is_recorded_when_it_starts_and_when_it_ends() {
    let server = server_with_audit_rules("rules: [{level: Metadata}]").await;
    let mut client = server.admin().await;
    let uri = format!("{CONFIGMAPS}?watch=1&timeoutSeconds=1");
    client.get(&uri).await;
    let mut stages = Vec::new();
    for stage in ["RequestReceived", "ResponseStarted", "ResponseComplete"] {
        let event = server.audit_event(&uri, |event| event["stage"] == stage);
        stages.push(event.await["auditID"].clone());
    }
    assert!(stages.iter().all(|id| *id == stages[0]), "{stages:?}");
}

#[tokio::test]
async fn a_request_keeps_the_audit_id_it_came_with() {
    let server = server().await;
    let mut client = server.admin().await;
    let uri = "/version?marker=given";
    let given = [("audit-id", "from-a-gateway")];
    let reply = client.call(Method::GET, uri, &given, "").await;
    assert_eq!(reply.headers["audit-id"], "from-a-gateway");
    assert_eq!(server.audited(uri).await["auditID"], "from-a-gateway");
    let uri = "/version?marker=made";
    let made = client.get(uri).await.headers["audit-id"].clone();
    assert_eq!(server.audited(uri).await["auditID"], made.to_str().unwrap());
}

#[tokio::test]
async fn a_request_refused_as_one_too_many_is_audited() {
    let limits = RequestLimits::new(&limits::Config {
        max_requests_inflight: 1,
        max_mutating_requests_inflight: 0,
        request_timeout: Duration::from_millis(400),
        ..limits::Config::default()
    });
    let stall = Arc::new(AtomicBool::new(false));
    let backend = Stalling {
        stall: stall.clone(),
        ..Stalling::default()
    };
    let server = server_on(Box::new(backend), Config::default(), limits).await;
    let grant = json!({
        "metadata": {"name": "jane"},
        "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin",
        },
        "subjects": [{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": "jane"}],
    });
    let bindings = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings";
    let granted = server.admin().await.post(bindings, &grant).await;
    assert_eq!(granted.status, StatusCode::CREATED, "{:?}", granted.body);
    stall.store(true, Ordering::SeqCst);
    let mut writers = tokio::task::JoinSet::new();
    for index in 0..4 {
        let mut client = server.client(Some(("jane", "devs"))).await;
        writers.spawn(async move {
            let object = json!({"metadata": {"name": format!("n-{index}")}});
            client.post(CONFIGMAPS, &object).await.status
        });
    }
    let answers = writers.join_all().await;
    stall.store(false, Ordering::SeqCst);
    assert!(answers.contains(&StatusCode::TOO_MANY_REQUESTS));
    let refused = |event: &Value| event["responseStatus"]["code"] == 429;
    let event = server.audit_event(CONFIGMAPS, refused).await;
    assert_eq!(event["user"]["username"], "jane");
}

#[tokio::test]
async fn a_request_that_fails_authentication_is_audited() {
    let server = server().await;
    let mut stranger = server.client(None).await;
    let uri = "/api/v1/namespaces/default/secrets?marker=unknown";
    let refused = stranger
        .call(Method::GET, uri, &[("authorization", "Bearer forged")], "")
        .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    let event = server.audited(uri).await;
    assert_eq!(event["responseStatus"]["code"], 401);
    assert_eq!(event["verb"], "list");
    assert_eq!(event["objectRef"]["resource"], "secrets");
    // Nobody was authenticated, and the token that failed is not written down.
    assert!(event["user"].get("username").is_none(), "{event}");
    assert!(!event.to_string().contains("forged"), "{event}");
}

#[tokio::test]
async fn an_address_that_guesses_join_tokens_is_no_longer_answered() {
    let server = server().await;
    let mut stranger = server.client(None).await;
    // An id that no token has costs nobody anything.
    for id in ["zzzzzz", JOIN_TOKENS[0].id] {
        let mut codes = Vec::new();
        for guess in 0..21 {
            let token = format!("Bearer {id}.{guess:016}");
            let headers = [("authorization", token.as_str())];
            let answer = stranger.call(Method::GET, "/api", &headers, "").await;
            codes.push(answer.status.as_u16());
        }
        assert_eq!(codes[..20], [401; 20]);
        let last = if id == JOIN_TOKENS[0].id { 429 } else { 401 };
        assert_eq!(codes[20], last, "{id}");
    }
    // A machine behind the same address joins with a token of its own.
    let AgentToken { id, secret, .. } = JOIN_TOKENS[1];
    let token = format!("Bearer {id}.{secret}");
    let headers = [("authorization", token.as_str())];
    let answer = stranger.call(Method::GET, "/api", &headers, "").await;
    assert_eq!(answer.status, StatusCode::OK);
    // Whoever has another credential is heard from the same address.
    let mut admin = server.admin().await;
    let answer = admin.call(Method::GET, "/api", &[], "").await;
    assert_eq!(answer.status, StatusCode::OK);
}

#[tokio::test]
async fn a_request_nobody_can_authenticate_in_time_is_audited() {
    // Takes connections and never says anything.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = TempDir::new();
    pki(&dir);
    let kubeconfig = dir.0.join("webhook.kubeconfig");
    let file = json!({
        "current-context": "it",
        "contexts": [{"name": "it", "context": {"cluster": "it"}}],
        "clusters": [{"name": "it", "cluster": {
            "server": format!("https://{}", silent.local_addr().unwrap()),
            "certificate-authority": dir.0.join("pki/server-ca.crt"),
        }}],
    });
    std::fs::write(&kubeconfig, file.to_string()).unwrap();
    let webhook = WebhookTokenConfig {
        kubeconfig: &kubeconfig,
        cache_ttl: Duration::ZERO,
    };
    let webhook = WebhookTokenAuthenticator::new(&webhook, vec!["api".to_owned()]).unwrap();
    let limits = RequestLimits::new(&limits::Config {
        request_timeout: Duration::from_millis(300),
        ..limits::Config::default()
    });
    let backend = Box::new(Memory::new());
    let webhook: Arc<dyn TokenAuthenticator> = Arc::new(webhook);
    let policy = Policy::default();
    let server = server_asking(backend, Config::default(), limits, policy, Some(webhook)).await;
    let mut stranger = server.client(None).await;
    let uri = "/api/v1/namespaces/default/secrets?marker=undecided";
    let refused = stranger
        .call(Method::GET, uri, &[("authorization", "Bearer opaque")], "")
        .await;
    assert_eq!(refused.status, StatusCode::GATEWAY_TIMEOUT);
    let event = server.audited(uri).await;
    assert_eq!(event["responseStatus"]["code"], 504);
    assert!(event["user"].get("username").is_none(), "{event}");
}

#[tokio::test]
async fn a_node_sees_its_own_pods_whole_and_the_others_as_network_peers() {
    let server = server().await;
    let mut admin = server.admin().await;
    let pods = "/api/v1/namespaces/default/pods";
    let pod = |name: &str, node: &str| {
        json!({
            "metadata": {
                "name": name,
                "labels": {"app": name},
                "annotations": {"note": "private"},
            },
            "spec": {
                "nodeName": node,
                "volumes": [{"name": "v", "secret": {"secretName": "credentials"}}],
                "containers": [{
                    "name": "c",
                    "image": "registry.example/private:1",
                    "env": [{"name": "PASSWORD", "value": "hunter2"}],
                    "ports": [{"name": "http", "containerPort": 8080}],
                }],
            },
        })
    };
    for (name, node) in [("mine", "n1"), ("theirs", "n2")] {
        let created = admin.post(pods, &pod(name, node)).await;
        assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    }
    let secret = json!({"metadata": {"name": "credentials"}, "data": {"k": "dg=="}});
    let secrets = "/api/v1/namespaces/default/secrets";
    assert_eq!(
        admin.post(secrets, &secret).await.status,
        StatusCode::CREATED
    );

    let mut node = server
        .client(Some(("system:node:n1", "system:nodes")))
        .await;
    let own = node
        .get("/api/v1/pods?fieldSelector=spec.nodeName%3Dn1")
        .await;
    assert_eq!(own.status, StatusCode::OK, "{:?}", own.body);
    let own = own.json();
    assert_eq!(own["items"].as_array().unwrap().len(), 1);
    assert_eq!(own["items"][0]["metadata"]["name"], "mine");
    assert_eq!(
        own["items"][0]["spec"]["containers"][0]["env"][0]["value"],
        "hunter2"
    );

    // Whatever lets a node list beyond its own pods, it is shown the network view of them.
    let granted = [
        ("impersonate-user", "system:node:n1"),
        ("impersonate-group", "system:nodes"),
        ("impersonate-group", "system:masters"),
    ];
    for path in [
        "/api/v1/pods",
        "/api/v1/namespaces/default/pods",
        "/api/v1/pods?fieldSelector=spec.nodeName%3Dn2",
        "/api/v1/pods?fieldSelector=spec.nodeName!%3Dn2",
    ] {
        let all = admin.call(Method::GET, path, &granted, "").await;
        assert_eq!(all.status, StatusCode::OK, "{path}: {:?}", all.body);
        let all = all.json();
        let items = all["items"].as_array().unwrap();
        assert!(!items.is_empty(), "{path}");
        for item in items {
            let name = item["metadata"]["name"].as_str().unwrap();
            assert_eq!(item["metadata"]["labels"]["app"], name, "{path}");
            assert!(item["metadata"].get("annotations").is_none(), "{path}");
            assert!(item["spec"]["nodeName"].is_string(), "{path}");
            assert!(item["spec"].get("volumes").is_none(), "{path}");
            let container = &item["spec"]["containers"][0];
            assert_eq!(container["ports"][0]["name"], "http", "{path}");
            assert!(container.get("env").is_none(), "{path}");
            assert!(container.get("image").is_none(), "{path}");
        }
    }

    // What its own pod uses it may get; what another node's pod is, or uses, it may not.
    assert_eq!(
        node.get(&format!("{pods}/mine")).await.status,
        StatusCode::OK
    );
    assert_eq!(
        node.get(&format!("{secrets}/credentials")).await.status,
        StatusCode::OK
    );
    assert_eq!(
        node.get(&format!("{pods}/theirs")).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(node.get(secrets).await.status, StatusCode::FORBIDDEN);
    let mut other = server
        .client(Some(("system:node:n3", "system:nodes")))
        .await;
    assert_eq!(
        other.get(&format!("{secrets}/credentials")).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        other.get(&format!("{pods}/mine")).await.status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn a_node_certificate_is_nobody_without_the_nodes_key() {
    let server = server().await;
    let spec = LeafSpec {
        common_name: "system:node:n1",
        organization: Some("system:nodes"),
        usage: Usage::Client,
        dns_names: &[],
        ip_addresses: &[],
    };
    let issue = || {
        let lifetime = Duration::from_secs(3600);
        let authority = server.pki.client_ca();
        authority
            .issue_with_key(&spec, KeyType::DEFAULT, lifetime, SystemTime::now())
            .unwrap()
    };
    let (own, squatter) = (issue(), issue());
    let pods = "/api/v1/pods?fieldSelector=spec.nodeName%3Dn1";
    let mut node = server.connected(Some(&own)).await;
    assert_eq!(node.get(pods).await.status, StatusCode::UNAUTHORIZED);
    let pin = key_pin(&own.certificate).unwrap();
    server.bind("n1", &pin).await;
    assert_eq!(node.get(pods).await.status, StatusCode::OK);
    let mut other = server.connected(Some(&squatter)).await;
    assert_eq!(other.get(pods).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_revoked_node_loses_its_open_watches_and_is_nobody() {
    let server = server().await;
    let node = Some(("system:node:n1", "system:nodes"));
    let mut watcher = server.client(node).await;
    let mut client = server.client(node).await;
    let pods = "/api/v1/pods?fieldSelector=spec.nodeName%3Dn1";
    let response = watcher
        .send(Method::GET, &format!("{pods}&watch=1"), &[], "")
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(client.get(pods).await.status, StatusCode::OK);

    let registry = Registry::new(server.store.clone());
    registry.node_identities().revoke("n1").await.unwrap();
    let ended = timeout(Duration::from_secs(10), response.into_body().collect()).await;
    assert!(ended.is_ok(), "the watch is still open");
    // On the connection it already had.
    assert_eq!(client.get(pods).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn tokens_for_the_pods_of_a_node_are_issued_only_when_they_count() {
    let server = server().await;
    let mut admin = server.admin().await;
    let accounts = "/api/v1/namespaces/default/serviceaccounts";
    let pods = "/api/v1/namespaces/default/pods";
    let pod = json!({"metadata": {"name": "web"}, "spec": {"nodeName": "n1",
        "serviceAccountName": "robot", "containers": [{"name": "c", "image": "web:1"}]}});
    for (path, body) in [
        ("/api/v1/nodes", json!({"metadata": {"name": "n1"}})),
        (accounts, json!({"metadata": {"name": "robot"}})),
        (pods, pod),
    ] {
        let created = admin.post(path, &body).await;
        assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    }
    let path = format!("{accounts}/robot/token");
    let request = json!({"spec": {"boundObjectRef": {"kind": "Pod", "name": "web"}}});
    assert_eq!(
        admin.post(&path, &request).await.status,
        StatusCode::CREATED
    );

    let registry = Registry::new(server.store.clone());
    let nodes = registry.node_identities();
    nodes.revoke("n1").await.unwrap();
    assert_eq!(
        admin.post(&path, &request).await.status,
        StatusCode::CONFLICT
    );
    nodes.allow("n1", &BTreeSet::new()).await.unwrap();
    let issued = timeout(Duration::from_secs(10), async {
        loop {
            let issued = admin.post(&path, &request).await;
            if issued.status == StatusCode::CREATED {
                return issued.json();
            }
            assert_eq!(issued.status, StatusCode::CONFLICT);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    let review = json!({"spec": {"token": issued["status"]["token"]}});
    let reviewed = admin
        .post("/apis/authentication.k8s.io/v1/tokenreviews", &review)
        .await
        .json();
    assert_eq!(reviewed["status"]["authenticated"], true, "{reviewed}");
}

#[tokio::test]
async fn every_page_of_a_long_list_of_pods_is_the_network_view() {
    let server = server().await;
    let mut admin = server.admin().await;
    let pods = "/api/v1/namespaces/default/pods";
    for i in 0..600 {
        let pod = json!({
            "metadata": {"name": format!("peer-{i:03}"), "annotations": {"note": "private"}},
            "spec": {
                "nodeName": "n2",
                "containers": [{
                    "name": "c",
                    "image": "registry.example/private:1",
                    "env": [{"name": "PASSWORD", "value": "hunter2"}],
                }],
            },
        });
        let created = admin.post(pods, &pod).await;
        assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    }
    let granted = [
        ("impersonate-user", "system:node:n1"),
        ("impersonate-group", "system:nodes"),
        ("impersonate-group", "system:masters"),
    ];
    let all = admin.call(Method::GET, pods, &granted, "").await;
    assert_eq!(all.status, StatusCode::OK, "{:?}", all.body);
    let text = String::from_utf8_lossy(&all.body);
    assert!(!text.contains("hunter2"));
    assert!(!text.contains("registry.example"));
    assert!(!text.contains("private"));
    let all = all.json();
    let items = all["items"].as_array().unwrap();
    assert_eq!(items.len(), 600);
    for item in items {
        assert_eq!(item["spec"]["nodeName"], "n2");
        assert_eq!(item["spec"]["containers"][0]["name"], "c");
    }

    let mut accept = granted.to_vec();
    accept.push(("accept", "application/vnd.kubernetes.protobuf"));
    let encoded = admin.call(Method::GET, pods, &accept, "").await;
    assert_eq!(encoded.status, StatusCode::OK);
    let text = String::from_utf8_lossy(&encoded.body);
    assert!(text.contains("peer-599"));
    assert!(!text.contains("hunter2"));
    assert!(!text.contains("registry.example"));
}

#[tokio::test]
async fn a_long_list_is_whole_in_every_form() {
    use v8s_api::proto;
    use v8s_api::schema::Tables;

    let server = server().await;
    let mut client = server.admin().await;
    for i in 0..600 {
        let object = json!({"metadata": {"name": format!("long-{i:03}")}, "data": {"k": "v"}});
        let created = client.post(CONFIGMAPS, &object).await;
        assert_eq!(created.status, StatusCode::CREATED);
    }
    let long = |items: &Value| {
        let names: Vec<String> = items
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item.pointer("/metadata/name")?.as_str())
            .filter(|name| name.starts_with("long-"))
            .map(str::to_owned)
            .collect();
        assert!(names.is_sorted(), "{names:?}");
        names.len()
    };

    let list = client.get(CONFIGMAPS).await.json();
    assert_eq!(list["kind"], "ConfigMapList");
    assert_eq!(long(&list["items"]), 600);
    assert!(list["metadata"]["resourceVersion"].is_string());
    assert!(list["metadata"].get("continue").is_none());
    let total = list["items"].as_array().unwrap().len();

    let pretty = client.get(&format!("{CONFIGMAPS}?pretty=true")).await;
    assert!(pretty.body.starts_with(b"{\n  \""));
    assert_eq!(pretty.json()["items"], list["items"]);

    let table = client
        .call(Method::GET, CONFIGMAPS, &[("accept", TABLE)], "")
        .await
        .json();
    assert_eq!(table["kind"], "Table");
    assert_eq!(table["columnDefinitions"][0]["name"], "Name");
    let rows = table["rows"].as_array().unwrap();
    assert_eq!(rows.len(), total);
    let objects: Vec<Value> = rows.iter().map(|row| row["object"].clone()).collect();
    assert_eq!(long(&Value::Array(objects)), 600);

    let partial = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1";
    let metadata = client
        .call(Method::GET, CONFIGMAPS, &[("accept", partial)], "")
        .await
        .json();
    assert_eq!(metadata["kind"], "PartialObjectMetadataList");
    assert_eq!(long(&metadata["items"]), 600);
    assert!(metadata["items"][0].get("data").is_none());

    let listed = client
        .call(Method::GET, CONFIGMAPS, &[("accept", PROTOBUF)], "")
        .await;
    assert_eq!(listed.headers[CONTENT_TYPE], PROTOBUF);
    let decoded = proto::decode(&listed.body, Tables::builtin()).unwrap();
    assert_eq!(decoded["kind"], "ConfigMapList");
    assert!(decoded["metadata"]["resourceVersion"].is_string());
    assert_eq!(long(&decoded["items"]), 600);

    let partial =
        "application/vnd.kubernetes.protobuf;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1";
    let listed = client
        .call(Method::GET, CONFIGMAPS, &[("accept", partial)], "")
        .await;
    assert_eq!(listed.status, StatusCode::OK, "{:?}", listed.body);
    let decoded = proto::decode(&listed.body, Tables::builtin()).unwrap();
    assert_eq!(decoded["kind"], "PartialObjectMetadataList");
    assert_eq!(long(&decoded["items"]), 600);
    assert!(decoded["items"][0].get("data").is_none());

    // For a client that takes gzip the long list is compressed, a short answer is not.
    let gzip = [("accept-encoding", "gzip")];
    let zipped = client.call(Method::GET, CONFIGMAPS, &gzip, "").await;
    assert_eq!(zipped.headers["content-encoding"], "gzip");
    assert_eq!(zipped.headers["vary"], "Accept-Encoding");
    let deflated = &zipped.body[10..zipped.body.len() - 8];
    let inflated = miniz_oxide::inflate::decompress_to_vec(deflated).unwrap();
    assert!(zipped.body.len() < inflated.len() / 2);
    let unzipped: Value = serde_json::from_slice(&inflated).unwrap();
    assert_eq!(unzipped["items"], list["items"]);
    let short = client
        .call(Method::GET, &format!("{CONFIGMAPS}/long-000"), &gzip, "")
        .await;
    assert!(short.headers.get("content-encoding").is_none());
    assert_eq!(short.json()["metadata"]["name"], "long-000");

    // A limit beyond a page: the list says ahead of its items where it goes on.
    let limited = client.get(&format!("{CONFIGMAPS}?limit=550")).await.json();
    assert_eq!(limited["items"].as_array().unwrap().len(), 550);
    assert_eq!(limited["metadata"]["remainingItemCount"], total - 550);
    let token = limited["metadata"]["continue"].as_str().unwrap();
    let rest = client
        .get(&format!("{CONFIGMAPS}?limit=550&continue={token}"))
        .await
        .json();
    assert_eq!(rest["items"].as_array().unwrap().len(), total - 550);
    assert!(rest["metadata"].get("continue").is_none());
    assert_eq!(
        limited["metadata"]["resourceVersion"],
        rest["metadata"]["resourceVersion"]
    );

    let selected = client
        .get(&format!("{CONFIGMAPS}?labelSelector=absent"))
        .await
        .json();
    assert_eq!(selected["items"], json!([]));
}

#[tokio::test]
async fn a_further_client_authority_names_users_outside_the_clusters_own_names() {
    let server = server().await;
    let now = SystemTime::now();
    let client = Usage::Client;

    let jane = server.further_whoami("jane", "devs", client, now).await;
    let jane = jane.unwrap().unwrap();
    assert_eq!(jane["username"], "jane");
    assert_eq!(jane["groups"], json!(["devs", "system:authenticated"]));

    for (name, group) in [
        ("jane", "system:masters"),
        ("jane", "system:nodes"),
        ("jane", "vibernetes:cluster-admins"),
        ("system:admin", "devs"),
        ("system:node:n1", "devs"),
        ("system:kube-scheduler", "devs"),
    ] {
        let refused = server.further_whoami(name, group, client, now).await;
        assert_eq!(
            refused,
            Some(Err(StatusCode::UNAUTHORIZED)),
            "{name} in {group}"
        );
    }

    // One for servers, and one whose hour has passed: at the handshake or at the request.
    let long_ago = now - Duration::from_secs(86400);
    for (usage, issued) in [(Usage::Server, now), (client, long_ago)] {
        let refused = server.further_whoami("jane", "devs", usage, issued).await;
        assert!(
            matches!(refused, None | Some(Err(StatusCode::UNAUTHORIZED))),
            "{usage:?}: {refused:?}"
        );
    }

    // The cluster's own authority goes on naming whom it likes.
    let (_, status) = server
        .first_request(Some(("admin", "system:masters")))
        .await;
    assert_eq!(status, StatusCode::OK);
    let mut node = server
        .client(Some(("system:node:n1", "system:nodes")))
        .await;
    let whoami = "/apis/authentication.k8s.io/v1/selfsubjectreviews";
    let reply = node.post(whoami, &json!({})).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.body);
}

#[tokio::test]
async fn request_bodies_nested_beyond_the_limit_are_refused() {
    let server = server().await;
    let mut client = server.admin().await;
    let deep = 10_000;
    let json = format!(
        r#"{{"metadata":{{"name":"deep"}},"data":{}{}}}"#,
        "[".repeat(deep),
        "]".repeat(deep)
    );
    let refused = client.call(Method::POST, CONFIGMAPS, &[], json).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.body
    );

    let unclosed = format!(
        r#"{{"metadata":{{"name":"deep"}},"data":{}"#,
        "[".repeat(deep)
    );
    let refused = client.call(Method::POST, CONFIGMAPS, &[], unclosed).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.body
    );

    let yaml = [("content-type", "application/yaml")];
    let manifest = format!(
        "metadata:\n  name: deep\ndata: {}{}\n",
        "[".repeat(deep),
        "]".repeat(deep)
    );
    let refused = client.call(Method::POST, CONFIGMAPS, &yaml, manifest).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.body
    );

    let merge = [("content-type", "application/merge-patch+json")];
    let body = json!({"metadata": {"name": "flat"}});
    assert_eq!(
        client.post(CONFIGMAPS, &body).await.status,
        StatusCode::CREATED
    );
    let patch = format!(
        r#"{{"metadata":{{"annotations":{}{}}}}}"#,
        "[".repeat(deep),
        "]".repeat(deep)
    );
    let path = format!("{CONFIGMAPS}/flat");
    let refused = client.call(Method::PATCH, &path, &merge, patch).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.body
    );
    assert_eq!(client.get(&path).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_write_that_creates_needs_the_right_to_create() {
    let server = server().await;
    let mut admin = server.admin().await;
    let mut pat = server.client(Some(("pat", "devs"))).await;
    let rbac = "/apis/rbac.authorization.k8s.io/v1/namespaces/default";
    let leases = "/apis/coordination.k8s.io/v1/namespaces/default/leases";
    let rule = |verbs: Value| {
        json!({
            "apiGroups": ["", "coordination.k8s.io"],
            "resources": ["configmaps", "leases"],
            "verbs": verbs,
        })
    };
    let role = json!({
        "metadata": {"name": "changer"},
        "rules": [rule(json!(["get", "patch", "update"]))],
    });
    assert_eq!(
        admin.post(&format!("{rbac}/roles"), &role).await.status,
        StatusCode::CREATED
    );
    let binding = json!({
        "metadata": {"name": "pat-changes"},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "changer"},
        "subjects": [{"kind": "User", "name": "pat"}],
    });
    let bound = admin.post(&format!("{rbac}/rolebindings"), &binding).await;
    assert_eq!(bound.status, StatusCode::CREATED, "{:?}", bound.body);

    let apply = [("content-type", "application/apply-patch+yaml")];
    let manifest = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: made\ndata:\n  k: v\n";
    let path = format!("{CONFIGMAPS}/made?fieldManager=pat");
    let refused = pat.call(Method::PATCH, &path, &apply, manifest).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{:?}", refused.body);
    assert!(
        refused.json()["message"]
            .as_str()
            .unwrap()
            .contains(r#"cannot create resource "configmaps""#),
        "{:?}",
        refused.body
    );
    let lease = json!({
        "apiVersion": "coordination.k8s.io/v1",
        "kind": "Lease",
        "metadata": {"name": "lock"},
        "spec": {"holderIdentity": "pat"},
    });
    let refused = pat.put(&format!("{leases}/lock"), &lease).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{:?}", refused.body);
    assert_eq!(
        admin.get(&format!("{CONFIGMAPS}/made")).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        admin.get(&format!("{leases}/lock")).await.status,
        StatusCode::NOT_FOUND
    );

    // What exists is changed as before.
    let existing = json!({"metadata": {"name": "old"}, "data": {"k": "v"}});
    assert_eq!(
        admin.post(CONFIGMAPS, &existing).await.status,
        StatusCode::CREATED
    );
    let manifest = manifest.replace("name: made", "name: old");
    let path = format!("{CONFIGMAPS}/old?fieldManager=pat&force=true");
    let applied = pat.call(Method::PATCH, &path, &apply, manifest).await;
    assert_eq!(applied.status, StatusCode::OK, "{:?}", applied.body);

    let role = json!({
        "metadata": {"name": "changer"},
        "rules": [rule(json!(["get", "patch", "update", "create"]))],
    });
    let replaced = admin.put(&format!("{rbac}/roles/changer"), &role).await;
    assert_eq!(replaced.status, StatusCode::OK, "{:?}", replaced.body);
    let created = pat.put(&format!("{leases}/lock"), &lease).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
}

#[tokio::test]
async fn a_secret_value_that_is_not_base64_is_not_repeated() {
    let server = server().await;
    let mut client = server.admin().await;
    let secrets = "/api/v1/namespaces/default/secrets";
    let body = json!({"metadata": {"name": "plain"}, "data": {"password": "hunter2!"}});
    let refused = client.post(secrets, &body).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.body
    );
    let text = String::from_utf8_lossy(&refused.body).into_owned();
    assert!(!text.contains("hunter2"), "{text}");
    assert!(text.contains("data.password"), "{text}");
    assert!(text.contains("invalid base64"), "{text}");
}

#[tokio::test]
async fn finalizers_gate_deletion() {
    let server = server().await;
    let mut client = server.admin().await;
    let body = json!({"metadata": {"name": "held", "finalizers": ["example.com/hold"]}});
    assert_eq!(
        client.post(CONFIGMAPS, &body).await.status,
        StatusCode::CREATED
    );
    let path = format!("{CONFIGMAPS}/held");

    let pending = client.delete(&path).await;
    assert_eq!(pending.status, StatusCode::OK);
    let accepted = client
        .call(
            Method::DELETE,
            &format!("{path}?orphanDependents=false"),
            &[],
            "",
        )
        .await;
    assert_eq!(accepted.status, StatusCode::ACCEPTED);
    let mut object = pending.json();
    assert_eq!(object["kind"], "ConfigMap");
    assert!(object["metadata"]["deletionTimestamp"].is_string());
    assert_eq!(client.get(&path).await.status, StatusCode::OK);

    object["metadata"]["finalizers"] = json!([]);
    assert_eq!(client.put(&path, &object).await.status, StatusCode::OK);
    assert_eq!(client.get(&path).await.status, StatusCode::NOT_FOUND);

    let created = client.create_configmap("guarded", &json!({})).await;
    let options =
        json!({"kind": "DeleteOptions", "apiVersion": "v1", "preconditions": {"uid": "other"}});
    let path = format!("{CONFIGMAPS}/guarded");
    let refused = client
        .call(Method::DELETE, &path, &[], options.to_string())
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    let options = json!({"preconditions": {"uid": created["metadata"]["uid"]}});
    let deleted = client
        .call(Method::DELETE, &path, &[], options.to_string())
        .await;
    assert_eq!(deleted.status, StatusCode::OK);

    for name in ["c1", "c2"] {
        client
            .create_configmap(name, &json!({"sweep": "yes"}))
            .await;
    }
    let swept = client
        .delete(&format!("{CONFIGMAPS}?labelSelector=sweep"))
        .await;
    assert_eq!(swept.status, StatusCode::OK);
    assert_eq!(swept.json()["items"].as_array().unwrap().len(), 2);
    let left = client
        .get(&format!("{CONFIGMAPS}?labelSelector=sweep"))
        .await
        .json();
    assert_eq!(left["items"], json!([]));
}

#[tokio::test]
async fn an_aggregation_rule_needs_cluster_admin() {
    let server = server().await;
    let mut admin = server.admin().await;
    let mut eve = server.client(Some(("eve", "devs"))).await;
    let roles = "/apis/rbac.authorization.k8s.io/v1/clusterroles";
    let bindings = "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings";
    let held = json!([
        {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterroles"],
         "verbs": ["create", "update", "get"]},
        {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]},
    ]);
    let editor = json!({"metadata": {"name": "role-editor"}, "rules": held});
    assert_eq!(admin.post(roles, &editor).await.status, StatusCode::CREATED);
    let binding = json!({
        "metadata": {"name": "eve-edits-roles"},
        "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "ClusterRole",
            "name": "role-editor",
        },
        "subjects": [{"kind": "User", "name": "eve"}],
    });
    assert_eq!(
        admin.post(bindings, &binding).await.status,
        StatusCode::CREATED
    );
    let gathering = json!({"clusterRoleSelectors": [
        {"matchLabels": {"kubernetes.io/bootstrapping": "rbac-defaults"}},
    ]});
    let refused = |reply: &Reply| {
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{:?}", reply.body);
        let message = reply.json()["message"].as_str().unwrap().to_owned();
        assert!(
            message.contains("must have cluster-admin privileges to use the aggregationRule"),
            "{message}"
        );
    };

    // What she holds she may put into a role; that it gathers the rest she may not add.
    let plain = json!({
        "metadata": {"name": "plain"},
        "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}],
    });
    let created = eve.post(roles, &plain).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let mut grown = created.json();
    grown["aggregationRule"] = gathering.clone();
    refused(&eve.put(&format!("{roles}/plain"), &grown).await);
    let fresh = json!({"metadata": {"name": "gather"}, "aggregationRule": gathering});
    refused(&eve.post(roles, &fresh).await);

    // Nor may she write the rules of a role that gathers.
    let made = admin.post(roles, &fresh).await;
    assert_eq!(made.status, StatusCode::CREATED, "{:?}", made.body);
    let mut rewritten = made.json();
    rewritten["rules"] = plain["rules"].clone();
    refused(&eve.put(&format!("{roles}/gather"), &rewritten).await);
    rewritten["aggregationRule"] = Value::Null;
    refused(&eve.put(&format!("{roles}/gather"), &rewritten).await);

    grown["metadata"]["resourceVersion"] = Value::Null;
    let allowed = admin.put(&format!("{roles}/plain"), &grown).await;
    assert_eq!(allowed.status, StatusCode::OK, "{:?}", allowed.body);

    // A label makes a role part of an aggregated one, so it is a grant like a rule: not
    // hers to put on a role whose rules she does not hold.
    let powerful = json!({
        "metadata": {"name": "powerful"},
        "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["*"]}],
    });
    let made = admin.post(roles, &powerful).await;
    assert_eq!(made.status, StatusCode::CREATED, "{:?}", made.body);
    let mut labelled = made.json();
    labelled["metadata"]["labels"] = json!({"rbac.authorization.k8s.io/aggregate-to-view": "true"});
    let reply = eve.put(&format!("{roles}/powerful"), &labelled).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{:?}", reply.body);
    assert!(
        reply.json()["message"]
            .as_str()
            .unwrap()
            .contains("attempting to grant RBAC permissions not currently held")
    );
    // What the garbage collector writes is no grant.
    let mut held_back = made.json();
    held_back["metadata"]["finalizers"] = json!(["example.com/hold"]);
    let reply = eve.put(&format!("{roles}/powerful"), &held_back).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
}

#[tokio::test]
async fn policy_authors_must_be_able_to_read_the_parameters() {
    let server = server().await;
    let mut admin = server.admin().await;
    let mut eve = server.client(Some(("eve", "devs"))).await;
    let rbac = "/apis/rbac.authorization.k8s.io/v1";
    let admission = "/apis/admissionregistration.k8s.io/v1";
    let policies = format!("{admission}/validatingadmissionpolicies");
    let bindings = format!("{admission}/validatingadmissionpolicybindings");
    let author = json!({
        "metadata": {"name": "policy-author"},
        "rules": [{
            "apiGroups": ["admissionregistration.k8s.io"],
            "resources": ["validatingadmissionpolicies", "validatingadmissionpolicybindings"],
            "verbs": ["create", "update", "get"],
        }],
    });
    let created = admin.post(&format!("{rbac}/clusterroles"), &author).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let subjects = json!([{"kind": "User", "name": "eve"}]);
    let grant = json!({
        "metadata": {"name": "eve-writes-policies"},
        "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "ClusterRole",
            "name": "policy-author",
        },
        "subjects": subjects,
    });
    let created = admin
        .post(&format!("{rbac}/clusterrolebindings"), &grant)
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);

    let policy = |name: &str, param_kind: Value| {
        let mut policy = json!({
            "metadata": {"name": name},
            "spec": {
                "failurePolicy": "Fail",
                "matchConstraints": {"resourceRules": [{
                    "operations": ["CREATE"], "apiGroups": ["example.com"],
                    "apiVersions": ["v1"], "resources": ["widgets"],
                }]},
                "validations": [{"expression": "true"}],
            },
        });
        if !param_kind.is_null() {
            policy["spec"]["paramKind"] = param_kind;
        }
        policy
    };
    let refused = |reply: &Reply, cause: &str| {
        assert_eq!(
            reply.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{:?}",
            reply.body
        );
        let message = reply.json()["message"].as_str().unwrap().to_owned();
        assert!(message.contains(cause), "{message}");
    };

    // A policy may take its parameters only from a kind its author may read all of.
    let plain = eve.post(&policies, &policy("plain", Value::Null)).await;
    assert_eq!(plain.status, StatusCode::CREATED, "{:?}", plain.body);
    let secrets = json!({"apiVersion": "v1", "kind": "Secret"});
    let reading = policy("reads-secrets", secrets.clone());
    refused(
        &eve.post(&policies, &reading).await,
        "spec.paramKind: Forbidden: user eve must have \"get\" permission on all objects of \
         the referenced paramKind (kind=Secret, apiVersion=v1)",
    );
    let mut turned = plain.json();
    turned["spec"]["paramKind"] = secrets;
    refused(
        &eve.put(&format!("{policies}/plain"), &turned).await,
        "must have \"get\" permission on all objects of the referenced paramKind",
    );
    let made = admin.post(&policies, &reading).await;
    assert_eq!(made.status, StatusCode::CREATED, "{:?}", made.body);

    // A binding may name only parameters its author may read.
    let binding = |name: &str, policy: &str, param_ref: Value| {
        json!({
            "metadata": {"name": name},
            "spec": {
                "policyName": policy,
                "paramRef": param_ref,
                "validationActions": ["Deny"],
            },
        })
    };
    let one = json!({
        "name": "credentials", "namespace": "default", "parameterNotFoundAction": "Deny",
    });
    refused(
        &eve.post(&bindings, &binding("one", "reads-secrets", one.clone()))
            .await,
        "spec.paramRef: Forbidden: user eve does not have \"get\" permission on the object \
         referenced by paramRef",
    );
    let many = json!({
        "selector": {}, "namespace": "default", "parameterNotFoundAction": "Deny",
    });
    refused(
        &eve.post(&bindings, &binding("many", "reads-secrets", many))
            .await,
        "does not have \"list\" permission on the object referenced by paramRef",
    );
    refused(
        &eve.post(&bindings, &binding("none", "missing", one.clone()))
            .await,
        "unable to get policy missing to determine minimum required permissions",
    );

    // With the right to get that one Secret the binding is hers to make.
    let reader = json!({
        "metadata": {"name": "credentials-reader"},
        "rules": [{
            "apiGroups": [""], "resources": ["secrets"],
            "resourceNames": ["credentials"], "verbs": ["get"],
        }],
    });
    let namespaced = format!("{rbac}/namespaces/default");
    let created = admin.post(&format!("{namespaced}/roles"), &reader).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let grant = json!({
        "metadata": {"name": "eve-reads-credentials"},
        "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "Role",
            "name": "credentials-reader",
        },
        "subjects": subjects,
    });
    let created = admin
        .post(&format!("{namespaced}/rolebindings"), &grant)
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let bound = eve
        .post(&bindings, &binding("one", "reads-secrets", one))
        .await;
    assert_eq!(bound.status, StatusCode::CREATED, "{:?}", bound.body);
}

#[tokio::test]
async fn a_binding_is_checked_on_every_change_but_the_collectors() {
    let server = server().await;
    let mut admin = server.admin().await;
    let mut eve = server.client(Some(("eve", "devs"))).await;
    let rbac = "/apis/rbac.authorization.k8s.io/v1";
    let bindings = format!("{rbac}/clusterrolebindings");
    let editor = json!({
        "metadata": {"name": "binding-editor"},
        "rules": [{
            "apiGroups": ["rbac.authorization.k8s.io"],
            "resources": ["clusterrolebindings"],
            "verbs": ["update", "get"],
        }],
    });
    let created = admin.post(&format!("{rbac}/clusterroles"), &editor).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let bind = |name: &str, role: &str, user: &str| {
        json!({
            "metadata": {"name": name},
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": role,
            },
            "subjects": [{
                "apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": user,
            }],
        })
    };
    let grant = bind("eve-edits-bindings", "binding-editor", "eve");
    let created = admin.post(&bindings, &grant).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let made = admin
        .post(&bindings, &bind("powerful", "cluster-admin", "root"))
        .await;
    assert_eq!(made.status, StatusCode::CREATED, "{:?}", made.body);

    let mut labelled = made.json();
    labelled["metadata"]["labels"] = json!({"team": "eve"});
    let reply = eve.put(&format!("{bindings}/powerful"), &labelled).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{:?}", reply.body);
    assert!(
        reply.json()["message"]
            .as_str()
            .unwrap()
            .contains("attempting to grant RBAC permissions not currently held")
    );
    let mut held_back = made.json();
    held_back["metadata"]["finalizers"] = json!(["example.com/hold"]);
    let reply = eve.put(&format!("{bindings}/powerful"), &held_back).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
}

#[tokio::test]
async fn rbac_allows_and_denies() {
    let server = server().await;
    let mut admin = server.admin().await;
    let mut jane = server.client(Some(("jane", "devs"))).await;
    let mut anonymous = server.client(None).await;

    let denied = jane.get(CONFIGMAPS).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert_eq!(
        denied.json()["message"],
        "configmaps is forbidden: User \"jane\" cannot list resource \"configmaps\" in API \
         group \"\" in the namespace \"default\""
    );
    assert_eq!(denied.json()["details"]["kind"], "configmaps");
    for path in [CONFIGMAPS, "/healthz", "/version", "/api"] {
        let refused = anonymous.get(path).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{path}");
    }
    assert_eq!(jane.get("/healthz").await.body, "ok");
    assert_eq!(jane.get("/version").await.json()["gitVersion"], "v1.38.0");
    assert_eq!(jane.get("/api").await.status, StatusCode::OK);

    let rbac = "/apis/rbac.authorization.k8s.io/v1/namespaces/default";
    let role = json!({
        "metadata": {"name": "reader"},
        "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list"]}],
    });
    assert_eq!(
        admin.post(&format!("{rbac}/roles"), &role).await.status,
        StatusCode::CREATED
    );
    let binding = json!({
        "metadata": {"name": "jane-reads"},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "reader"},
        "subjects": [{"kind": "User", "name": "jane"}],
    });
    let bound = admin.post(&format!("{rbac}/rolebindings"), &binding).await;
    assert_eq!(bound.status, StatusCode::CREATED, "{:?}", bound.body);
    assert_eq!(
        bound.json()["subjects"][0]["apiGroup"],
        "rbac.authorization.k8s.io"
    );

    assert_eq!(jane.get(CONFIGMAPS).await.status, StatusCode::OK);
    let write = jane
        .post(CONFIGMAPS, &json!({"metadata": {"name": "x"}}))
        .await;
    assert_eq!(write.status, StatusCode::FORBIDDEN);
    assert_eq!(
        jane.get("/api/v1/namespaces/kube-system/configmaps")
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    // Jane may not hand out what she does not hold, nor become someone else.
    let escalation = json!({
        "metadata": {"name": "more"},
        "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}],
    });
    let writer = json!({
        "metadata": {"name": "rbac-writer"},
        "rules": [{"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles"], "verbs": ["create"]}],
    });
    admin.post(&format!("{rbac}/roles"), &writer).await;
    let mut binding = binding.clone();
    binding["metadata"]["name"] = "jane-writes-roles".into();
    binding["roleRef"]["name"] = "rbac-writer".into();
    admin.post(&format!("{rbac}/rolebindings"), &binding).await;
    let refused = jane.post(&format!("{rbac}/roles"), &escalation).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert!(
        refused.json()["message"]
            .as_str()
            .unwrap()
            .contains("attempting to grant RBAC permissions not currently held")
    );
    let held = json!({
        "metadata": {"name": "same"},
        "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}],
    });
    assert_eq!(
        jane.post(&format!("{rbac}/roles"), &held).await.status,
        StatusCode::CREATED
    );

    let impersonating = [
        ("impersonate-user", "admin"),
        ("impersonate-group", "system:masters"),
    ];
    let refused = jane
        .call(Method::GET, "/api/v1/secrets", &impersonating, "")
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let as_jane = admin
        .call(
            Method::GET,
            "/api/v1/secrets",
            &[("impersonate-user", "jane")],
            "",
        )
        .await;
    assert_eq!(as_jane.status, StatusCode::FORBIDDEN);
    assert!(
        as_jane.json()["message"]
            .as_str()
            .unwrap()
            .contains("User \"jane\" cannot list")
    );

    let review = json!({"spec": {"resourceAttributes": {"namespace": "default", "verb": "list", "resource": "configmaps"}}});
    let reviews = "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews";
    let answer = jane.post(reviews, &review).await;
    assert_eq!(answer.status, StatusCode::CREATED);
    assert_eq!(answer.json()["status"]["allowed"], true);
    let review = json!({"spec": {"resourceAttributes": {"namespace": "default", "verb": "delete", "resource": "configmaps"}}});
    assert_eq!(
        jane.post(reviews, &review).await.json()["status"]["allowed"],
        false
    );
    let whoami = jane
        .post(
            "/apis/authentication.k8s.io/v1/selfsubjectreviews",
            &json!({}),
        )
        .await;
    assert_eq!(whoami.json()["status"]["userInfo"]["username"], "jane");
    assert_eq!(
        whoami.json()["status"]["userInfo"]["groups"],
        json!(["devs", "system:authenticated"])
    );
    let rules = jane
        .post(
            "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
            &json!({"spec": {"namespace": "default"}}),
        )
        .await
        .json();
    let resources = rules["status"]["resourceRules"].as_array().unwrap();
    assert!(
        resources
            .iter()
            .any(|rule| rule["resources"] == json!(["configmaps"]))
    );
    assert_eq!(rules["status"]["incomplete"], false);
    assert!(rules["status"].get("evaluationError").is_none());

    // A node's rights follow from what is bound to it; the list says it is not all.
    let mut node = server
        .client(Some(("system:node:n1", "system:nodes")))
        .await;
    let rules = node
        .post(
            "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
            &json!({"spec": {"namespace": "default"}}),
        )
        .await
        .json();
    assert_eq!(rules["status"]["incomplete"], true);
    assert_eq!(
        rules["status"]["evaluationError"],
        "node authorizer does not support user rule resolution"
    );
}

/// Serves a custom resource of the group `example.com`, in place of the one that had its
/// name.
fn serve_custom(registry: &Registry, plural: &str, kind: &str, namespaced: bool) {
    use v8s_api::ident::{GroupVersionKind, GroupVersionResource};
    use v8s_api::schema::OwnedSchema;
    use v8s_apiserver::registry::{ResourceInfo, strategy};

    let gvr = GroupVersionResource::new("example.com", "v1", plural);
    let resource = gvr.group_resource();
    let info = ResourceInfo::dynamic(
        gvr,
        GroupVersionKind::new("example.com", "v1", kind),
        namespaced,
        Arc::new(OwnedSchema::from_openapi(&json!({"type": "object"})).unwrap()),
        Arc::new(strategy::Plain),
        &[],
        &["create", "delete", "get", "list", "update", "watch"],
    );
    let versions = vec![Arc::new(info)];
    assert!(registry.catalog().set_dynamic(&resource, versions));
}

#[tokio::test]
async fn rights_in_a_namespace_end_when_the_resource_leaves_it() {
    let server = server().await;
    serve_custom(&server.registry, "widgets", "Widget", true);
    let mut admin = server.admin().await;
    let foo = json!({"metadata": {"name": "foo"}});
    let made = admin.post("/api/v1/namespaces", &foo).await;
    assert_eq!(made.status, StatusCode::CREATED);
    admin.let_jane_rule_foo().await;
    let widget = |owner: &str| {
        json!({
            "apiVersion": "example.com/v1",
            "kind": "Widget",
            "metadata": {"name": "w", "labels": {"owner": owner}},
        })
    };

    let identity = server.identity("jane", "devs");
    let config = client_config(&server.pki, Some(&identity), &["http/1.1"]);
    let mut stream = connect(server.address, config).await.unwrap();
    let body = widget("jane").to_string();
    let head = format!(
        "PUT /apis/example.com/v1/namespaces/foo/widgets/w HTTP/1.1\r\nhost: localhost\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\
         expect: 100-continue\r\nconnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    // The server asks for the body when it reads it: the request is authorized by then.
    let mut go_on = [0; "HTTP/1.1 100 Continue\r\n\r\n".len()];
    let read = timeout(Duration::from_secs(10), stream.read_exact(&mut go_on));
    read.await.unwrap().unwrap();
    assert!(go_on.starts_with(b"HTTP/1.1 100"));

    serve_custom(&server.registry, "widgets", "Widget", false);
    let path = "/apis/example.com/v1/widgets";
    let made = admin.post(path, &widget("admin")).await;
    assert_eq!(made.status, StatusCode::CREATED, "{:?}", made.body);
    stream.write_all(body.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let read = timeout(Duration::from_secs(10), stream.read_to_end(&mut answer));
    read.await.unwrap().unwrap();
    let answer = String::from_utf8_lossy(&answer);
    assert!(answer.starts_with("HTTP/1.1 404"), "{answer}");
    let listed = admin.get(path).await.json();
    let items = listed["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["metadata"]["labels"]["owner"], "admin");
}

#[tokio::test]
async fn rights_in_a_namespace_end_with_it() {
    const NOT_SERVED: &str = "the server could not find the requested resource";
    /// Answered by the streaming module, which this server does not have.
    const CONNECT: [&str; 5] = ["attach", "exec", "log", "portforward", "proxy"];
    let methods = [
        (Method::GET, "get"),
        (Method::POST, "create"),
        (Method::PUT, "update"),
        (Method::PATCH, "patch"),
        (Method::DELETE, "delete"),
    ];

    let server = server().await;
    serve_custom(&server.registry, "namespaces", "Namespace", true);
    let mut admin = server.admin().await;
    let mut jane = server.client(Some(("jane", "devs"))).await;
    let others = "/apis/example.com/v1/namespaces";
    for namespace in ["foo", "bar"] {
        let body = json!({"metadata": {"name": namespace}});
        let made = admin.post("/api/v1/namespaces", &body).await;
        assert_eq!(made.status, StatusCode::CREATED, "{:?}", made.body);
        let body = json!({
            "apiVersion": "example.com/v1",
            "kind": "Namespace",
            "metadata": {"name": format!("in-{namespace}")},
        });
        let path = format!("{others}/{namespace}/namespaces");
        let made = admin.post(&path, &body).await;
        assert_eq!(made.status, StatusCode::CREATED, "{:?}", made.body);
    }
    admin.let_jane_rule_foo().await;

    for resource in server.registry.catalog().iter() {
        let gvr = &resource.gvr;
        let root = if gvr.group.is_empty() {
            format!("/api/{}", gvr.version)
        } else {
            format!("/apis/{}/{}", gvr.group, gvr.version)
        };
        let everywhere = format!("{root}/{}", gvr.resource);
        let in_foo = format!("{root}/namespaces/foo/{}", gvr.resource);
        let (right, wrong) = if resource.namespaced {
            (&in_foo, &everywhere)
        } else {
            (&everywhere, &in_foo)
        };
        let mut refused = vec![
            format!("{wrong}/x"),
            format!("{right}//scale"),
            format!("{right}/%2e%2e"),
        ];
        if !resource.namespaced {
            refused.push(wrong.clone());
        }
        for subresource in &resource.subresources {
            refused.push(format!("{wrong}/x/{subresource}"));
            refused.push(format!("{right}//{subresource}"));
        }
        for path in &refused {
            for (method, _) in &methods {
                let reply = jane.call(method.clone(), path, &[], "").await;
                assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {path}");
                assert_eq!(reply.json()["message"], NOT_SERVED, "{method} {path}");
            }
        }
        if resource.namespaced {
            for (method, verb) in &methods {
                let expected = if *verb == "get" {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::METHOD_NOT_ALLOWED
                };
                let reply = jane.call(method.clone(), &everywhere, &[], "").await;
                assert_eq!(reply.status, expected, "{method} {everywhere}");
            }
        }
        // A subresource shows and does only what it is for, not the object it is of.
        for subresource in &resource.subresources {
            if CONNECT.contains(subresource) {
                continue;
            }
            let path = format!("{right}/x/{subresource}");
            for (method, verb) in &methods {
                if !resource.has_subresource_verb(subresource, verb) {
                    let reply = admin.call(method.clone(), &path, &[], "").await;
                    let refused = StatusCode::METHOD_NOT_ALLOWED;
                    assert_eq!(reply.status, refused, "{method} {path}");
                }
            }
        }
    }

    for (path, expected) in [
        ("/api/v1/namespaces/foo", StatusCode::OK),
        ("/api/v1/namespaces/bar", StatusCode::FORBIDDEN),
        ("/api/v1/namespaces", StatusCode::FORBIDDEN),
        ("/apis/example.com/v1/namespaces", StatusCode::FORBIDDEN),
        ("/apis/example.com/v1/namespaces/foo", StatusCode::NOT_FOUND),
        (
            "/apis/example.com/v1/namespaces/foo/namespaces/in-foo",
            StatusCode::OK,
        ),
        (
            "/apis/example.com/v1/namespaces/bar/namespaces/in-bar",
            StatusCode::FORBIDDEN,
        ),
    ] {
        assert_eq!(jane.get(path).await.status, expected, "{path}");
    }
    let listed = jane.get(&format!("{others}/foo/namespaces")).await.json();
    let listed = listed["items"].as_array().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["metadata"]["name"], "in-foo");
}

#[tokio::test]
async fn tables_metadata_and_negotiation() {
    let server = server().await;
    let mut client = server.admin().await;
    client.create_configmap("a", &json!({})).await;

    let table = client
        .call(Method::GET, CONFIGMAPS, &[("accept", TABLE)], "")
        .await
        .json();
    assert_eq!(table["kind"], "Table");
    assert_eq!(table["apiVersion"], "meta.k8s.io/v1");
    let columns: Vec<&str> = table["columnDefinitions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert_eq!(columns, ["Name", "Data", "Age"]);
    let row = table["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["cells"][0] == "a")
        .unwrap();
    assert_eq!(row["cells"][1], 1);
    assert_eq!(row["object"]["kind"], "PartialObjectMetadata");
    assert!(table["metadata"]["resourceVersion"].is_string());

    let one = client
        .call(
            Method::GET,
            &format!("{CONFIGMAPS}/a"),
            &[("accept", TABLE)],
            "",
        )
        .await;
    assert_eq!(one.json()["rows"].as_array().unwrap().len(), 1);
    let namespaces = client
        .call(Method::GET, "/api/v1/namespaces", &[("accept", TABLE)], "")
        .await;
    let columns = &namespaces.json()["columnDefinitions"];
    assert_eq!(columns[1]["name"], "Status");

    let partial = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1";
    let metadata = client
        .call(Method::GET, CONFIGMAPS, &[("accept", partial)], "")
        .await
        .json();
    assert_eq!(metadata["kind"], "PartialObjectMetadataList");
    assert!(metadata["items"][0].get("data").is_none());
    assert_eq!(metadata["items"][0]["kind"], "PartialObjectMetadata");

    let yaml = [("accept", "application/yaml")];
    let refused = client.call(Method::GET, CONFIGMAPS, &yaml, "").await;
    assert_eq!(refused.status, StatusCode::NOT_ACCEPTABLE);
    assert_eq!(refused.json()["reason"], "NotAcceptable");
    let body = [("content-type", "application/vnd.kubernetes.protobuf")];
    let unreadable = client.call(Method::POST, CONFIGMAPS, &body, "{}").await;
    assert_eq!(unreadable.status, StatusCode::BAD_REQUEST);
    let either = [(
        "accept",
        "application/vnd.kubernetes.protobuf,application/json",
    )];
    assert_eq!(
        client
            .call(Method::GET, CONFIGMAPS, &either, "")
            .await
            .status,
        StatusCode::OK
    );

    let pretty = client.get(&format!("{CONFIGMAPS}/a?pretty=true")).await;
    assert!(pretty.body.starts_with(b"{\n  \""));
    let large = vec![b' '; 4 * 1024 * 1024];
    let too_large = client.call(Method::POST, CONFIGMAPS, &[], large).await;
    assert_eq!(too_large.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn component_statuses_are_not_served() {
    let server = server().await;
    let mut client = server.admin().await;
    for path in [
        "/api/v1/componentstatuses",
        "/api/v1/componentstatuses/scheduler",
    ] {
        assert_eq!(client.get(path).await.status, StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn requests_to_endpoints_warn_of_their_deprecation() {
    const PATH: &str = "/api/v1/namespaces/default/endpoints";
    let server = server().await;
    let mut client = server.admin().await;
    let named = format!("{PATH}/mine");
    let object = json!({"metadata": {"name": "mine"}});
    let replies = [
        client.post(PATH, &object).await,
        client.get(PATH).await,
        client.get("/api/v1/endpoints").await,
        client.get(&named).await,
        client.put(&named, &object).await,
        client.delete(&named).await,
        client.get(&named).await,
    ];
    let codes = replies.each_ref().map(|reply| reply.status.as_u16());
    assert_eq!(codes, [201, 200, 200, 200, 200, 200, 404]);
    for reply in &replies {
        let warnings: Vec<_> = reply.headers.get_all("warning").iter().collect();
        assert_eq!(
            warnings,
            [
                r#"299 - "v1 Endpoints is deprecated in v1.33+; use discovery.k8s.io/v1 EndpointSlice""#
            ]
        );
    }
    let event = server.audited(&named).await;
    assert_eq!(event["annotations"]["k8s.io/deprecated"], "true");

    let slices = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices";
    let current = client.get(slices).await;
    assert_eq!(current.status, StatusCode::OK);
    assert!(!current.headers.contains_key("warning"));
    let event = server.audited(slices).await;
    assert!(event["annotations"].get("k8s.io/deprecated").is_none());

    let watch = format!("{PATH}?watch=true");
    let watched = client.send(Method::GET, &watch, &[], "").await;
    assert!(watched.headers().contains_key("warning"));
}

#[tokio::test]
async fn discovery_and_documents() {
    let server = server().await;
    let mut client = server.admin().await;

    let versions = client.get("/api").await.json();
    assert_eq!(versions["versions"], json!(["v1"]));
    let address = &versions["serverAddressByClientCIDRs"][0]["serverAddress"];
    assert_eq!(address, &json!(server.address.to_string()));
    let groups = client.get("/apis").await.json();
    assert_eq!(groups["kind"], "APIGroupList");
    let core = client.get("/api/v1").await.json();
    let resources = core["resources"].as_array().unwrap();
    let configmaps = resources
        .iter()
        .find(|r| r["name"] == "configmaps")
        .unwrap();
    assert_eq!(configmaps["shortNames"], json!(["cm"]));
    assert_eq!(configmaps["namespaced"], true);
    assert!(resources.iter().any(|r| r["name"] == "namespaces/finalize"));

    let aggregated =
        "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList,application/json";
    let reply = client
        .call(Method::GET, "/apis", &[("accept", aggregated)], "")
        .await;
    assert_eq!(
        reply.headers[CONTENT_TYPE],
        "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList"
    );
    assert_eq!(reply.json()["kind"], "APIGroupDiscoveryList");
    let etag = reply.headers["etag"].to_str().unwrap().to_owned();
    let unchanged = client
        .call(
            Method::GET,
            "/apis",
            &[("accept", aggregated), ("if-none-match", &etag)],
            "",
        )
        .await;
    assert_eq!(unchanged.status, StatusCode::NOT_MODIFIED);

    let index = client.get("/openapi/v3").await.json();
    let url = index["paths"]["api/v1"]["serverRelativeURL"]
        .as_str()
        .unwrap();
    let document = client.get(url).await;
    assert_eq!(document.status, StatusCode::OK);
    assert!(document.json()["components"]["schemas"]["io.k8s.api.core.v1.ConfigMap"].is_object());
    let zipped = client
        .call(
            Method::GET,
            "/openapi/v2",
            &[("accept-encoding", "gzip")],
            "",
        )
        .await;
    assert_eq!(zipped.headers["content-encoding"], "gzip");
    assert!(zipped.body.len() < 2 * 1024 * 1024);

    assert_eq!(client.get("/readyz").await.status, StatusCode::OK);
    for path in ["/nope", "/api/v1/watch/pods"] {
        assert_eq!(
            client.get(path).await.status,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    assert_eq!(
        client
            .call(Method::GET, CONFIGMAPS, &[(ACCEPT.as_str(), "*/*")], "")
            .await
            .status,
        StatusCode::OK
    );
    assert!(server.store.revision() > 0);
}

#[tokio::test]
async fn a_token_kept_in_a_secret_counts_while_the_secret_holds_it() {
    let server = server().await;
    let mut admin = server.admin().await;
    let accounts = "/api/v1/namespaces/default/serviceaccounts";
    let account = admin
        .post(accounts, &json!({"metadata": {"name": "robot"}}))
        .await
        .json();
    let secrets = "/api/v1/namespaces/default/secrets";
    let secret = json!({
        "metadata": {
            "name": "robot-token",
            "annotations": {"kubernetes.io/service-account.name": "robot"},
        },
        "type": "kubernetes.io/service-account-token",
    });
    let created = admin.post(secrets, &secret).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);

    let registry = Registry::new(server.store.clone());
    let issuer = "https://kubernetes.default.svc.cluster.local".to_owned();
    registry.set_tokens(Tokens {
        authenticators: Vec::new(),
        audiences: vec![issuer.clone()],
        issuer: TokenIssuer::new(issuer, server.pki.service_account_signing_key()),
    });
    let uid = account["metadata"]["uid"].as_str().unwrap();
    let token = registry
        .secret_token("default", "robot", uid, "robot-token")
        .unwrap();
    let bearer = format!("Bearer {token}");
    let mut robot = server.client(None).await;
    let whoami = "/apis/authentication.k8s.io/v1/selfsubjectreviews";
    let headers = [("authorization", bearer.as_str())];

    // The signature alone is not enough: the Secret has to hold the token.
    let refused = robot.call(Method::POST, whoami, &headers, "{}").await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);

    let path = format!("{secrets}/robot-token");
    let merge = [("content-type", "application/merge-patch+json")];
    let kept = json!({"stringData": {"token": token}}).to_string();
    let patched = admin.call(Method::PATCH, &path, &merge, kept).await;
    assert_eq!(patched.status, StatusCode::OK, "{:?}", patched.body);
    let accepted = robot.call(Method::POST, whoami, &headers, "{}").await;
    assert_eq!(accepted.status, StatusCode::CREATED, "{:?}", accepted.body);
    assert!(accepted.headers.get("warning").is_none());

    let removed = admin.call(Method::DELETE, &path, &[], "").await;
    assert_eq!(removed.status, StatusCode::OK, "{:?}", removed.body);
    let refused = robot.call(Method::POST, whoami, &headers, "{}").await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);

    // A Secret made again under the name is another one, even with the same token.
    let mut again = secret;
    again["stringData"] = json!({"token": token});
    let created = admin.post(secrets, &again).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let refused = robot.call(Method::POST, whoami, &headers, "{}").await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_expired_service_account_token_is_refused_as_upstream_refuses_it() {
    let server = server().await;
    let issuer = "https://kubernetes.default.svc.cluster.local".to_owned();
    let issuer = TokenIssuer::new(issuer, server.pki.service_account_signing_key());
    let reference = |name: &str| ObjectRef {
        name: name.to_owned(),
        uid: format!("{name}-uid"),
    };
    let spec = TokenSpec {
        namespace: "default",
        service_account: &reference("robot"),
        binding: &Binding::Pod {
            pod: reference("robot-0"),
            node: None,
        },
        audiences: &["https://kubernetes.default.svc.cluster.local".to_owned()],
        expiration_seconds: 3607,
        warn_after_seconds: 0,
    };
    let issued = SystemTime::now() - Duration::from_secs(2 * 3600);
    let token = issuer.issue(&spec, issued).unwrap().token;

    let mut robot = server.client(None).await;
    let uri = "/api/v1/namespaces/default/configmaps?marker=expired";
    let bearer = format!("Bearer {token}");
    let refused = robot
        .call(Method::GET, uri, &[("authorization", &bearer)], "")
        .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        refused.json(),
        json!({
            "kind": "Status",
            "apiVersion": "v1",
            "metadata": {},
            "status": "Failure",
            "message": "Unauthorized",
            "reason": "Unauthorized",
            "code": 401,
        })
    );
    assert!(refused.headers.get("www-authenticate").is_none());
    let event = server.audited(uri).await;
    assert_eq!(event["responseStatus"]["code"], 401);
    assert!(event["user"].get("username").is_none(), "{event}");
    assert!(!event.to_string().contains(&token), "{event}");
}

#[tokio::test]
async fn service_account_tokens_are_issued_and_accepted() {
    let server = server().await;
    let mut admin = server.admin().await;
    let accounts = "/api/v1/namespaces/default/serviceaccounts";
    let account = admin
        .post(accounts, &json!({"metadata": {"name": "robot"}}))
        .await;
    assert_eq!(account.status, StatusCode::CREATED);

    let request = json!({"spec": {"expirationSeconds": 600}});
    let issued = admin
        .post(&format!("{accounts}/robot/token"), &request)
        .await;
    assert_eq!(issued.status, StatusCode::CREATED, "{:?}", issued.body);
    let issued = issued.json();
    assert_eq!(issued["kind"], "TokenRequest");
    assert_eq!(
        issued["spec"]["audiences"],
        json!(["https://kubernetes.default.svc.cluster.local"])
    );
    let token = issued["status"]["token"].as_str().unwrap();
    let too_short = json!({"spec": {"expirationSeconds": 5}});
    let refused = admin
        .post(&format!("{accounts}/robot/token"), &too_short)
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    let nobody = admin
        .post(&format!("{accounts}/nobody/token"), &request)
        .await;
    assert_eq!(nobody.status, StatusCode::NOT_FOUND);
    for (metadata, code) in [
        (json!({"name": "another"}), StatusCode::UNPROCESSABLE_ENTITY),
        (json!({"namespace": "kube-system"}), StatusCode::BAD_REQUEST),
        (
            json!({"uid": "11111111-2222-3333-4444-555555555555"}),
            StatusCode::CONFLICT,
        ),
    ] {
        let mismatched = json!({"metadata": metadata, "spec": {"expirationSeconds": 600}});
        let refused = admin
            .post(&format!("{accounts}/robot/token"), &mismatched)
            .await;
        assert_eq!(refused.status, code, "{:?}", refused.body);
    }
    let attesting = |reference: Value| {
        json!({"spec": {
            "audiences": ["https://example.com"],
            "boundObjectRef": reference,
            "attestations": {"admissionReviewAPIGroups": ["apps"]},
        }})
    };
    let webhook = json!({
        "kind": "ValidatingWebhookConfiguration",
        "apiVersion": "admissionregistration.k8s.io/v1",
        "name": "hook",
    });
    let unattested = json!({"spec": {"boundObjectRef": {"kind": "ConfigMap", "apiVersion": "v1"}}});
    for (request, code) in [
        (attesting(Value::Null), StatusCode::UNPROCESSABLE_ENTITY),
        (attesting(webhook), StatusCode::BAD_REQUEST),
        (unattested, StatusCode::BAD_REQUEST),
    ] {
        let refused = admin
            .post(&format!("{accounts}/robot/token"), &request)
            .await;
        assert_eq!(refused.status, code, "{:?}", refused.body);
    }
    let named = json!({"metadata": {"name": "robot", "namespace": "default"}, "spec": {}});
    let issued_named = admin.post(&format!("{accounts}/robot/token"), &named).await;
    assert_eq!(issued_named.status, StatusCode::CREATED);

    let mut robot = server.client(None).await;
    let bearer = format!("Bearer {token}");
    let whoami = robot
        .call(
            Method::POST,
            "/apis/authentication.k8s.io/v1/selfsubjectreviews",
            &[("authorization", &bearer)],
            "{}",
        )
        .await;
    assert_eq!(whoami.status, StatusCode::CREATED, "{:?}", whoami.body);
    let user = &whoami.json()["status"]["userInfo"];
    assert_eq!(user["username"], "system:serviceaccount:default:robot");
    assert_eq!(user["uid"], account.json()["metadata"]["uid"]);
    let issued = "authentication.kubernetes.io/issued-credential-id";
    let event = server
        .audit_event(&format!("{accounts}/robot/token"), |event| {
            event["annotations"][issued].is_string()
        })
        .await;
    assert_eq!(
        event["annotations"][issued],
        user["extra"]["authentication.kubernetes.io/credential-id"][0]
    );
    let forged = robot
        .call(
            Method::GET,
            "/api",
            &[("authorization", "Bearer nonsense")],
            "",
        )
        .await;
    assert_eq!(forged.status, StatusCode::UNAUTHORIZED);
    assert_eq!(forged.json()["reason"], "Unauthorized");

    let review = json!({"spec": {"token": token}});
    let reviewed = admin
        .post("/apis/authentication.k8s.io/v1/tokenreviews", &review)
        .await
        .json();
    assert_eq!(reviewed["status"]["authenticated"], true);
    assert_eq!(
        reviewed["status"]["user"]["username"],
        "system:serviceaccount:default:robot"
    );
    assert_eq!(
        reviewed["status"]["user"]["groups"],
        json!([
            "system:serviceaccounts",
            "system:serviceaccounts:default",
            "system:authenticated"
        ])
    );

    // A token for another audience is reviewed by whoever answers to that audience.
    let request = json!({"spec": {"audiences": ["vault"], "expirationSeconds": 600}});
    let issued = admin
        .post(&format!("{accounts}/robot/token"), &request)
        .await
        .json();
    let foreign = issued["status"]["token"].as_str().unwrap();
    let review = json!({"spec": {"token": foreign, "audiences": ["vault", "other"]}});
    let reviewed = admin
        .post("/apis/authentication.k8s.io/v1/tokenreviews", &review)
        .await
        .json();
    assert_eq!(reviewed["status"]["authenticated"], true, "{reviewed}");
    assert_eq!(reviewed["status"]["audiences"], json!(["vault"]));
    assert_eq!(
        reviewed["status"]["user"]["username"],
        "system:serviceaccount:default:robot"
    );
    for audiences in [json!([]), json!(["other"])] {
        let review = json!({"spec": {"token": foreign, "audiences": audiences}});
        let reviewed = admin
            .post("/apis/authentication.k8s.io/v1/tokenreviews", &review)
            .await
            .json();
        assert!(
            reviewed["status"].get("authenticated").is_none(),
            "{reviewed}"
        );
        assert!(reviewed["status"]["error"].is_string(), "{reviewed}");
    }
    let stranger = robot
        .call(
            Method::GET,
            "/api",
            &[("authorization", &format!("Bearer {foreign}"))],
            "",
        )
        .await;
    assert_eq!(stranger.status, StatusCode::UNAUTHORIZED);

    // The token dies with its account.
    assert_eq!(
        admin.delete(&format!("{accounts}/robot")).await.status,
        StatusCode::OK
    );
    let stale = robot
        .call(Method::GET, "/api", &[("authorization", &bearer)], "")
        .await;
    assert_eq!(stale.status, StatusCode::UNAUTHORIZED);
}

const PROTOBUF: &str = "application/vnd.kubernetes.protobuf";

#[tokio::test]
async fn protobuf_bodies_lists_and_watch_frames() {
    use v8s_api::proto;
    use v8s_api::schema::Tables;

    let tables = Tables::builtin();
    let server = server().await;
    let mut client = server.admin().await;
    let object = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "p", "labels": {"app": "x"}},
        "data": {"k": "v"},
    });
    let schema = tables.kind("", "v1", "ConfigMap").unwrap();
    let body = proto::encode(&object, schema).unwrap().bytes;
    let both = [("content-type", PROTOBUF), ("accept", PROTOBUF)];
    let created = client.call(Method::POST, CONFIGMAPS, &both, body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    assert_eq!(created.headers[CONTENT_TYPE], PROTOBUF);
    let created = proto::decode(&created.body, tables).unwrap();
    assert_eq!(created["data"], json!({"k": "v"}));
    assert_eq!(created["metadata"]["namespace"], "default");

    let accept = [("accept", PROTOBUF)];
    let path = format!("{CONFIGMAPS}/p");
    let read = client.call(Method::GET, &path, &accept, "").await;
    assert_eq!(proto::decode(&read.body, tables).unwrap(), created);
    let as_json = client.get(&path).await.json();
    assert_eq!(as_json, created);

    let listed = client.call(Method::GET, CONFIGMAPS, &accept, "").await;
    assert_eq!(listed.headers[CONTENT_TYPE], PROTOBUF);
    let list = proto::decode(&listed.body, tables).unwrap();
    assert_eq!(list["kind"], "ConfigMapList");
    let names: Vec<&str> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["metadata"]["name"].as_str())
        .collect();
    assert!(names.contains(&"p"), "{names:?}");
    assert!(list["metadata"]["resourceVersion"].is_string());

    let metadata =
        "application/vnd.kubernetes.protobuf;as=PartialObjectMetadata;g=meta.k8s.io;v=v1";
    let partial = client
        .call(Method::GET, &path, &[("accept", metadata)], "")
        .await;
    let partial = proto::decode(&partial.body, tables).unwrap();
    assert_eq!(partial["kind"], "PartialObjectMetadata");
    assert_eq!(partial["metadata"]["labels"], json!({"app": "x"}));

    let table = "application/vnd.kubernetes.protobuf;as=Table;g=meta.k8s.io;v=v1";
    let refused = client
        .call(Method::GET, &path, &[("accept", table)], "")
        .await;
    assert_eq!(refused.status, StatusCode::NOT_ACCEPTABLE);
    let gnostic = "application/com.github.proto-openapi.spec.v2@v1.0+protobuf";
    let described = client
        .call(Method::GET, "/openapi/v2", &[("accept", gnostic)], "")
        .await;
    assert_eq!(described.status, StatusCode::OK);
    assert_eq!(
        described.headers[CONTENT_TYPE],
        "application/com.github.proto-openapi.spec.v2.v1.0+protobuf"
    );
    assert!(described.body.starts_with(b"\x0a\x032.0"));

    let mut watcher = server.admin().await;
    let stream = [("accept", "application/vnd.kubernetes.protobuf;stream=watch")];
    let watch = format!("{CONFIGMAPS}?watch=true&fieldSelector=metadata.name%3Dp");
    let response = watcher.send(Method::GET, &watch, &stream, "").await;
    assert_eq!(
        response.headers()[CONTENT_TYPE],
        "application/vnd.kubernetes.protobuf;stream=watch"
    );
    let options = json!({"apiVersion": "v1", "kind": "DeleteOptions", "gracePeriodSeconds": 0});
    let options_schema = tables.kind("", "v1", "DeleteOptions").unwrap();
    let options = proto::encode(&options, options_schema).unwrap().bytes;
    let deleted = client.call(Method::DELETE, &path, &both, options).await;
    assert_eq!(deleted.status, StatusCode::OK, "{:?}", deleted.body);

    let mut body = response.into_body();
    let mut buffer = Vec::new();
    let mut events = Vec::new();
    let event_schema = tables.kind("", "v1", "WatchEvent").unwrap();
    while events.len() < 2 {
        let frame = timeout(Duration::from_secs(10), body.frame())
            .await
            .unwrap()
            .unwrap();
        buffer.extend_from_slice(&frame.unwrap().into_data().unwrap());
        while let Some((event, rest)) = proto::read_frame(&buffer) {
            events.push(proto::decode_message(event, event_schema).unwrap());
            buffer = rest.to_vec();
        }
    }
    assert_eq!(events[0]["type"], "ADDED");
    assert_eq!(events[1]["type"], "DELETED");
}

#[tokio::test]
async fn apply_and_field_ownership() {
    let server = server().await;
    let mut client = server.admin().await;
    let agent = [("user-agent", "kubectl/v1.38.0 (linux/amd64)")];
    let body = json!({"metadata": {"name": "a"}, "data": {"k": "v"}});
    let created = client
        .call(Method::POST, CONFIGMAPS, &agent, body.to_string())
        .await
        .json();
    let managed = &created["metadata"]["managedFields"];
    assert_eq!(managed[0]["manager"], "kubectl");
    assert_eq!(managed[0]["operation"], "Update");
    assert_eq!(managed[0]["fieldsV1"]["f:data"]["f:k"], json!({}));

    let apply = [("content-type", "application/apply-patch+yaml")];
    let manifest = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n  k: mine\n";
    let path = format!("{CONFIGMAPS}/a?fieldManager=applier");
    let conflict = client.call(Method::PATCH, &path, &apply, manifest).await;
    assert_eq!(conflict.status, StatusCode::CONFLICT, "{:?}", conflict.body);
    assert_eq!(conflict.json()["details"]["causes"][0]["field"], ".data.k");
    let forced = client
        .call(
            Method::PATCH,
            &format!("{path}&force=true"),
            &apply,
            manifest,
        )
        .await;
    assert_eq!(forced.status, StatusCode::OK, "{:?}", forced.body);
    assert_eq!(forced.json()["data"]["k"], "mine");

    let fresh = format!("{CONFIGMAPS}/fresh?fieldManager=applier");
    let manifest = manifest.replace("name: a", "name: fresh");
    let applied = client.call(Method::PATCH, &fresh, &apply, manifest).await;
    assert_eq!(applied.status, StatusCode::CREATED, "{:?}", applied.body);
    let managed = &applied.json()["metadata"]["managedFields"];
    assert_eq!(managed[0]["operation"], "Apply");

    let yaml = [("content-type", "application/yaml")];
    let manifest = "metadata:\n  name: yam\ndata:\n  k: v\n";
    let created = client.call(Method::POST, CONFIGMAPS, &yaml, manifest).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    // The last value of a repeated key counts, and the client hears of it.
    let twice = "metadata:\n  name: twice\ndata:\n  k: a\n  k: b\n";
    let strict = format!("{CONFIGMAPS}?fieldValidation=Strict");
    let refused = client.call(Method::POST, &strict, &yaml, twice).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    let message = refused.json()["message"].as_str().unwrap().to_owned();
    assert!(
        message.contains("strict decoding error: yaml: "),
        "{message}"
    );
    let warned = client.call(Method::POST, CONFIGMAPS, &yaml, twice).await;
    assert_eq!(warned.status, StatusCode::CREATED);
    assert!(warned.headers.contains_key("warning"));
    assert_eq!(warned.json()["data"], json!({"k": "b"}));

    let pods = "/api/v1/namespaces/default/pods";
    let pod = "metadata:\n  name: whole\nspec:\n  activeDeadlineSeconds: 80.0\n  containers:\n  \
               - {name: c, image: i, ports: [{containerPort: 8e1}]}\n";
    let created = client.call(Method::POST, pods, &yaml, pod).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let spec = &created.json()["spec"];
    assert_eq!(spec["activeDeadlineSeconds"], json!(80));
    assert_eq!(
        spec["containers"][0]["ports"][0]["containerPort"],
        json!(80)
    );
    let refused = client
        .call(
            Method::POST,
            pods,
            &[("content-type", "application/json")],
            r#"{"metadata": {"name": "float"}, "spec": {"activeDeadlineSeconds": 80.0,
                "containers": [{"name": "c", "image": "i"}]}}"#,
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);

    let unknown = [("content-type", "text/plain")];
    let refused = client.call(Method::POST, CONFIGMAPS, &unknown, "x").await;
    assert_eq!(refused.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let refused = client
        .call(Method::PATCH, &format!("{CONFIGMAPS}/a"), &unknown, "x")
        .await;
    assert_eq!(refused.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[tokio::test]
async fn a_server_that_cannot_confirm_it_is_current_asks_the_client_to_retry() {
    let server = server().await;
    let mut admin = server.admin().await;
    server.store.barrier(Arc::new(|| {
        Box::pin(async { Err(v8s_store::TxnError::Following) })
    }));

    for path in [
        "/api/v1/namespaces/default",
        "/api/v1/namespaces/default/configmaps",
    ] {
        let reply = admin.get(path).await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert_eq!(reply.headers["retry-after"], "1", "{path}");
        let status = reply.json();
        assert_eq!(status["kind"], "Status");
        assert_eq!(status["status"], "Failure");
        assert_eq!(status["code"], 503);
        assert_eq!(status["reason"], "ServiceUnavailable");
        assert_eq!(status["details"], json!({"retryAfterSeconds": 1}));
    }

    // What a client has seen was agreed on before, and is served.
    let reply = admin
        .get("/api/v1/namespaces/default/configmaps?resourceVersion=0")
        .await;
    assert_eq!(reply.status, StatusCode::OK);
}
