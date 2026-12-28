use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsAcceptor;
use v8s_api::ident::GroupVersionResource;
use v8s_api::status::Status;
use v8s_crypto::alg::KeyType;
use v8s_crypto::cert::{CertificateAuthority, LeafSpec, TrustBundle, Usage, Validity};
use v8s_crypto::key::PrivateKey;
use v8s_crypto::tls::{certified_key, server_config};

use super::manifests::tests::Files;
use super::tests::{CONFIGMAPS, Fixture, GIVEN_UP, PODS, pod};
use super::webhook::{Configurations, WebhookConfiguration};
use super::webhook_client::{
    Backend, Client, Connection, Dialer, Endpoint, Identity, Target, WebhookUsers,
};
use super::*;
use crate::pki::pem_encode;
use crate::registry::WriteOptions;

static MUTATING: GroupVersionResource = GroupVersionResource::from_static(
    "admissionregistration.k8s.io",
    "v1",
    "mutatingwebhookconfigurations",
);
static VALIDATING: GroupVersionResource = GroupVersionResource::from_static(
    "admissionregistration.k8s.io",
    "v1",
    "validatingwebhookconfigurations",
);

#[derive(Debug)]
struct Certificate(Arc<CertifiedKey>);

impl ResolvesServerCert for Certificate {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// Alters one webhook entry for a test case.
type Change = Box<dyn Fn(&mut Value)>;

type Handler = Arc<dyn Fn(&str, &Value) -> Value + Send + Sync>;

/// A webhook server on the loopback interface with a certificate for
/// `hook.default.svc` and `localhost`.
struct Server {
    address: SocketAddr,
    /// The CA as `caBundle` carries it.
    ca_bundle: String,
    /// The server's own certificate as a `caBundle`, and another one of the same CA.
    own_bundle: String,
    sibling_bundle: String,
    /// The `request` of every review received, with the path it was posted to.
    received: Arc<Mutex<Vec<(String, Value)>>>,
    /// The authorization of every review received.
    authorizations: Arc<Mutex<Vec<Option<String>>>>,
    connections: Arc<AtomicUsize>,
    /// Takes connections that need no network, where the clock of the test stands still
    /// as long as there is something to do.
    in_memory: mpsc::UnboundedSender<Box<dyn Connection>>,
}

fn now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

impl Server {
    /// `answer` maps the path and the review's request to the review's `response`
    /// without its uid.
    async fn start(delay: Duration, answer: Handler) -> Self {
        let validity = Validity {
            not_before: now() - 60,
            not_after: now() + 3600,
        };
        Self::start_with_certificate(delay, answer, validity).await
    }

    /// As [`Server::start`], with a certificate of the server valid for `serving`.
    async fn start_with_certificate(delay: Duration, answer: Handler, serving: Validity) -> Self {
        let validity = Validity {
            not_before: now() - 60,
            not_after: now() + 3600,
        };
        let (authority, _) =
            CertificateAuthority::generate(KeyType::DEFAULT, "webhook-ca", validity).unwrap();
        let key = PrivateKey::generate(KeyType::DEFAULT).unwrap();
        let issue = |validity| {
            let spec = LeafSpec {
                common_name: "hook",
                organization: None,
                usage: Usage::Server,
                dns_names: &["hook.default.svc".to_owned(), "localhost".to_owned()],
                ip_addresses: &[],
            };
            authority.issue(&spec, key.public_key(), validity).unwrap()
        };
        let leaf = issue(serving);
        let bundle = |certificate: &CertificateDer<'static>| {
            STANDARD.encode(pem_encode("CERTIFICATE", certificate))
        };
        let (own_bundle, sibling_bundle) = (bundle(&leaf), bundle(&issue(validity)));
        let certificate = Arc::new(Certificate(Arc::new(
            certified_key(vec![leaf], &key).unwrap(),
        )));
        let trust = TrustBundle::new([authority.certificate().clone()]).unwrap();
        let mut config = server_config(&trust, certificate).unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let (log, count) = (Arc::clone(&received), Arc::clone(&connections));
        let authorizations = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&authorizations);
        let (in_memory, mut dialed) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let stream: Box<dyn Connection> = tokio::select! {
                    Some(stream) = dialed.recv() => stream,
                    accepted = listener.accept() => match accepted {
                        Ok((stream, _)) => Box::new(stream) as Box<dyn Connection>,
                        Err(_) => return,
                    },
                };
                count.fetch_add(1, Ordering::SeqCst);
                let (acceptor, answer, log) =
                    (acceptor.clone(), Arc::clone(&answer), Arc::clone(&log));
                let seen = Arc::clone(&seen);
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let service =
                        service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                            let (answer, log) = (Arc::clone(&answer), Arc::clone(&log));
                            let authorization = request
                                .headers()
                                .get(http::header::AUTHORIZATION)
                                .map(|value| value.to_str().unwrap().to_owned());
                            seen.lock().unwrap().push(authorization);
                            async move {
                                let path = request.uri().path().to_owned();
                                let body = request.into_body().collect().await?.to_bytes();
                                let review: Value = serde_json::from_slice(&body).unwrap();
                                if path == "/images" {
                                    assert_eq!(review["apiVersion"], "imagepolicy.k8s.io/v1alpha1");
                                    assert_eq!(review["kind"], "ImageReview");
                                    log.lock()
                                        .unwrap()
                                        .push((path.clone(), review["spec"].clone()));
                                    let answer = answer(&path, &review["spec"]);
                                    let status = answer["code"].as_u64().unwrap_or(200);
                                    let review = json!({
                                        "apiVersion": review["apiVersion"],
                                        "kind": review["kind"],
                                        "status": answer,
                                    });
                                    let mut response = hyper::Response::new(Full::new(
                                        Bytes::from(review.to_string()),
                                    ));
                                    *response.status_mut() =
                                        u16::try_from(status).unwrap().try_into().unwrap();
                                    return Ok::<_, hyper::Error>(response);
                                }
                                log.lock()
                                    .unwrap()
                                    .push((path.clone(), review["request"].clone()));
                                tokio::time::sleep(delay).await;
                                let mut response = answer(&path, &review["request"]);
                                let body = if path == "/garbage" {
                                    Bytes::from_static(b"not json")
                                } else {
                                    if response.get("uid").is_none() {
                                        response["uid"] = review["request"]["uid"].clone();
                                    }
                                    json!({
                                        "apiVersion": "admission.k8s.io/v1",
                                        "kind": "AdmissionReview",
                                        "response": response,
                                    })
                                    .to_string()
                                    .into()
                                };
                                Ok::<_, hyper::Error>(hyper::Response::new(Full::new(body)))
                            }
                        });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Self {
            address,
            ca_bundle: bundle(authority.certificate()),
            own_bundle,
            sibling_bundle,
            received,
            authorizations,
            connections,
            in_memory,
        }
    }

    fn requests(&self) -> Vec<(String, Value)> {
        self.received.lock().unwrap().clone()
    }

    /// A webhook entry that reaches this server as the Service `default/hook`.
    fn webhook(&self, name: &str, path: &str) -> Value {
        json!({
            "name": name,
            "clientConfig": {
                "service": {"namespace": "default", "name": "hook", "path": path},
                "caBundle": self.ca_bundle,
            },
            "rules": [{
                "operations": ["CREATE", "UPDATE"],
                "apiGroups": [""],
                "apiVersions": ["v1"],
                "resources": ["configmaps"],
            }],
            "sideEffects": "None",
            "admissionReviewVersions": ["v1"],
        })
    }
}

/// Sends every Service to one address, as a resolver for a cluster with one webhook.
struct ToAddress(SocketAddr);

impl Dialer for ToAddress {
    fn dial<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, io::Result<Box<dyn Connection>>> {
        Box::pin(async move {
            match target {
                Target::Service { .. } => {
                    Ok(Box::new(TcpStream::connect(self.0).await?) as Box<dyn Connection>)
                }
                Target::Host { host, port } => {
                    Ok(Box::new(TcpStream::connect((host.as_str(), *port)).await?)
                        as Box<dyn Connection>)
                }
            }
        })
    }
}

/// Reaches a server without a network, but for the Service `silent`, which never takes a
/// connection.
struct InMemory {
    server: mpsc::UnboundedSender<Box<dyn Connection>>,
    /// Gets a permit for every call of `silent`.
    waiting: Arc<Semaphore>,
}

impl InMemory {
    fn new(server: &Server) -> Self {
        Self {
            server: server.in_memory.clone(),
            waiting: Arc::new(Semaphore::new(0)),
        }
    }
}

impl Dialer for InMemory {
    fn dial<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, io::Result<Box<dyn Connection>>> {
        Box::pin(async move {
            if matches!(target, Target::Service { name, .. } if name == "silent") {
                self.waiting.add_permits(1);
                std::future::pending::<()>().await;
            }
            let (ours, theirs) = tokio::io::duplex(64 * 1024);
            let sent = self.server.send(Box::new(theirs));
            sent.map_err(|_| io::Error::from(io::ErrorKind::ConnectionRefused))?;
            Ok(Box::new(ours) as Box<dyn Connection>)
        })
    }
}

struct NoAccess;

impl crate::authz::Authorizer for NoAccess {
    fn authorize(&self, _: &crate::authz::Attributes<'_>) -> crate::authz::Authorization {
        crate::authz::Authorization::no_opinion("")
    }
}

async fn fixture(server: &Server) -> Fixture {
    fixture_with(server, WebhookUsers::default).await
}

async fn fixture_with(server: &Server, users: impl Fn() -> WebhookUsers) -> Fixture {
    let settings = WebhookConfiguration::default();
    fixture_from(server, &settings, users).await.unwrap()
}

async fn fixture_from(
    server: &Server,
    mutating: &WebhookConfiguration,
    users: impl Fn() -> WebhookUsers,
) -> Result<Fixture, String> {
    let client = Client::new(Arc::new(ToAddress(server.address)));
    fixture_through(client, mutating, users).await
}

async fn fixture_through(
    client: Client,
    mutating: &WebhookConfiguration,
    users: impl Fn() -> WebhookUsers,
) -> Result<Fixture, String> {
    let client = Arc::new(client);
    let config = Registry::store_config(v8s_store::Config::default());
    let store = v8s_store::Store::open(Box::new(v8s_store::Memory::new()), config).unwrap();
    let kinds = Registry::new(store);
    let validating = WebhookConfiguration::default();
    Ok(Fixture::new(vec![
        Step::asynchronous(MutatingAdmissionWebhook::new(
            Arc::clone(&client),
            Arc::new(NoAccess),
            Configurations::new(MUTATING.clone(), mutating, users(), &kinds)?,
        )),
        Step::asynchronous(ValidatingAdmissionWebhook::new(
            client,
            Arc::new(NoAccess),
            Configurations::new(VALIDATING.clone(), &validating, users(), &kinds)?,
        )),
    ])
    .await)
}

fn patch(operations: &Value) -> Value {
    json!({
        "allowed": true,
        "patchType": "JSONPatch",
        "patch": STANDARD.encode(operations.to_string()),
    })
}

fn config(name: &str, webhooks: &[Value]) -> Value {
    json!({"metadata": {"name": name}, "webhooks": webhooks})
}

fn map(name: &str) -> Value {
    json!({"metadata": {"name": name}, "data": {"k": "v"}})
}

async fn create_map(f: &Fixture, name: &str) -> Result<Value, Status> {
    f.create(&CONFIGMAPS, Some("default"), map(name)).await
}

fn allow() -> Handler {
    Arc::new(|_, _| json!({"allowed": true}))
}

#[tokio::test]
async fn a_mutating_webhook_patches_and_a_validating_one_sees_the_result() {
    let server = Server::start(
        Duration::ZERO,
        Arc::new(|path, request| match path {
            "/mutate" => patch(&json!([{"op": "add", "path": "/data/added", "value": "yes"}])),
            _ if request["object"]["data"]["added"] == "yes" => json!({
                "allowed": true,
                "warnings": ["seen"],
                "auditAnnotations": {"key": "value"},
            }),
            _ => json!({"allowed": false, "status": {"message": "not mutated"}}),
        }),
    )
    .await;
    let f = fixture(&server).await;
    f.create(
        &MUTATING,
        None,
        config("m", &[server.webhook("mutate.example.com", "/mutate")]),
    )
    .await
    .unwrap();
    f.create(
        &VALIDATING,
        None,
        config("v", &[server.webhook("check.example.com", "/check")]),
    )
    .await
    .unwrap();

    let scope = v8s_api::ident::ResourceScope::namespaced(CONFIGMAPS.clone(), "default");
    let written = f
        .registry
        .create(
            &f.user,
            &scope,
            map("a").to_string().as_bytes(),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    let stored: Value = serde_json::from_slice(&written.object).unwrap();
    assert_eq!(stored["data"], json!({"k": "v", "added": "yes"}));
    assert_eq!(written.warnings, ["seen"]);
    assert!(
        written
            .audit_annotations
            .contains(&("check.example.com/key".to_owned(), "value".to_owned()))
    );
    assert!(written.audit_annotations.contains(&(
        "mutation.webhook.admission.k8s.io/round_0_index_0".to_owned(),
        r#"{"configuration":"m","mutated":true,"webhook":"mutate.example.com"}"#.to_owned(),
    )));
    let patched = written
        .audit_annotations
        .iter()
        .find(|(key, _)| key == "patch.webhook.admission.k8s.io/round_0_index_0");
    assert_eq!(
        serde_json::from_str::<Value>(&patched.unwrap().1).unwrap(),
        json!({
            "configuration": "m",
            "webhook": "mutate.example.com",
            "patch": [{"op": "add", "path": "/data/added", "value": "yes"}],
            "patchType": "JSONPatch",
        })
    );

    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    let (path, review) = &requests[0];
    assert_eq!(path, "/mutate");
    assert_eq!(
        review["kind"],
        json!({"group": "", "version": "v1", "kind": "ConfigMap"})
    );
    assert_eq!(
        review["resource"],
        json!({"group": "", "version": "v1", "resource": "configmaps"})
    );
    assert_eq!(review["requestKind"], review["kind"]);
    assert_eq!(review["operation"], "CREATE");
    assert_eq!(review["namespace"], "default");
    assert_eq!(review["name"], "a");
    assert_eq!(review["userInfo"]["username"], f.user.name.as_str());
    assert_eq!(review["dryRun"], false);
    assert_eq!(review["oldObject"], Value::Null);
    assert_eq!(review["object"]["metadata"]["name"], "a");
    assert_eq!(review["options"]["kind"], "CreateOptions");
    assert_eq!(review["options"]["apiVersion"], "meta.k8s.io/v1");

    // An update carries the stored object as oldObject.
    let mut changed = stored.clone();
    changed["data"]["k"] = "w".into();
    f.update(&CONFIGMAPS, Some("default"), changed)
        .await
        .unwrap();
    let requests = server.requests();
    assert_eq!(requests[2].1["operation"], "UPDATE");
    assert_eq!(requests[2].1["oldObject"]["data"]["k"], "v");
    // Both calls of the first request and both of the second shared connections.
    assert!(server.connections.load(Ordering::SeqCst) <= 2);
}

#[tokio::test]
async fn a_refusal_carries_the_webhooks_message_and_code() {
    let server = Server::start(
        Duration::ZERO,
        Arc::new(|path, _| match path {
            "/message" => {
                json!({"allowed": false, "status": {"message": "no thanks", "code": 418}})
            }
            "/reason" => json!({"allowed": false, "status": {"reason": "Forbidden", "code": 200}}),
            _ => json!({"allowed": false}),
        }),
    )
    .await;
    for (path, message, code) in [
        (
            "/message",
            "admission webhook \"deny.example.com\" denied the request: no thanks",
            418,
        ),
        (
            "/reason",
            "admission webhook \"deny.example.com\" denied the request: Forbidden",
            400,
        ),
        (
            "/silent",
            "admission webhook \"deny.example.com\" denied the request without explanation",
            400,
        ),
    ] {
        let f = fixture(&server).await;
        f.create(
            &VALIDATING,
            None,
            config("v", &[server.webhook("deny.example.com", path)]),
        )
        .await
        .unwrap();
        let refused = create_map(&f, "a").await.unwrap_err();
        assert_eq!((refused.message.as_str(), refused.code), (message, code));
    }
}

#[tokio::test]
async fn what_a_refusing_webhook_adds_reaches_the_audit_record_and_the_client() {
    let server = Server::start(
        Duration::ZERO,
        Arc::new(|_, _| {
            json!({
                "allowed": false,
                "warnings": ["think again"],
                "auditAnnotations": {"key": "value", "a/b": "no name", "": "no name"},
            })
        }),
    )
    .await;
    let mutation = (
        "mutation.webhook.admission.k8s.io/round_0_index_0".to_owned(),
        r#"{"configuration":"c","mutated":false,"webhook":"deny.example.com"}"#.to_owned(),
    );
    let own = ("deny.example.com/key".to_owned(), "value".to_owned());
    for (kind, expected) in [
        (&MUTATING, vec![own.clone(), mutation]),
        (&VALIDATING, vec![own]),
    ] {
        let f = fixture(&server).await;
        let webhooks = config("c", &[server.webhook("deny.example.com", "/x")]);
        f.create(kind, None, webhooks).await.unwrap();
        let (annotations, warnings) = remarks::collect(async {
            create_map(&f, "a").await.unwrap_err();
            remarks::annotations()
        })
        .await;
        assert_eq!(annotations.into_iter().collect::<Vec<_>>(), expected);
        assert_eq!(warnings, ["think again"]);
    }
}

#[tokio::test]
async fn the_failure_policy_decides_about_a_webhook_that_cannot_be_asked() {
    let server = Server::start(Duration::ZERO, allow()).await;
    let cases: Vec<(&str, Change, &str)> = vec![
        (
            "wrong CA",
            Box::new(|webhook| {
                let other = unrelated_ca();
                webhook["clientConfig"]["caBundle"] = other.into();
            }),
            "failed calling webhook \"w.example.com\": failed to call webhook: Post \
             \"https://hook.default.svc:443/x?timeout=10s\": tls: ",
        ),
        (
            "no CA",
            Box::new(|webhook| {
                webhook["clientConfig"]
                    .as_object_mut()
                    .unwrap()
                    .remove("caBundle");
            }),
            // The system's authorities stand in for the bundle. They did not issue
            // this webhook's certificate; a system without any refuses as well.
            "failed calling webhook \"w.example.com\": ",
        ),
        (
            "not an AdmissionReview",
            Box::new(|webhook| webhook["clientConfig"]["service"]["path"] = "/garbage".into()),
            "failed calling webhook \"w.example.com\": failed to call webhook: expected ",
        ),
    ];
    for (case, change, expected) in cases {
        for (policy, kind) in [
            ("Fail", &VALIDATING),
            ("Ignore", &VALIDATING),
            ("Fail", &MUTATING),
            ("Ignore", &MUTATING),
        ] {
            let f = fixture(&server).await;
            let mut webhook = server.webhook("w.example.com", "/x");
            webhook["failurePolicy"] = policy.into();
            change(&mut webhook);
            f.create(kind, None, config("c", &[webhook])).await.unwrap();
            let scope = v8s_api::ident::ResourceScope::namespaced(CONFIGMAPS.clone(), "default");
            let result = f
                .registry
                .create(
                    &f.user,
                    &scope,
                    map("a").to_string().as_bytes(),
                    &WriteOptions::default(),
                )
                .await;
            if policy == "Ignore" {
                let written = result.unwrap_or_else(|e| panic!("{case}: {e:?}"));
                let key = if std::ptr::eq(kind, &MUTATING) {
                    "failed-open.mutation.webhook.admission.k8s.io/round_0_index_0"
                } else {
                    "failed-open.validating.webhook.admission.k8s.io/round_0_index_0"
                };
                assert!(
                    written
                        .audit_annotations
                        .contains(&(key.to_owned(), "w.example.com".to_owned())),
                    "{case}: {:?}",
                    written.audit_annotations
                );
            } else {
                let refused = result.unwrap_err();
                assert_eq!(refused.code, 500, "{case}");
                let expected = format!("Internal error occurred: {expected}");
                assert!(
                    refused.message.starts_with(&expected),
                    "{case}: {}",
                    refused.message
                );
            }
        }
    }
}

#[tokio::test]
async fn webhooks_have_to_accept_v1_and_are_called_with_it() {
    let server = Server::start(Duration::ZERO, allow()).await;
    for kind in [&MUTATING, &VALIDATING] {
        let f = fixture(&server).await;
        let mut webhook = server.webhook("w.example.com", "/x");
        webhook["admissionReviewVersions"] = json!(["v1beta1"]);
        let refused = f
            .create(kind, None, config("c", &[webhook.clone()]))
            .await
            .unwrap_err();
        assert_eq!(refused.code, 422);
        assert!(
            refused.message.contains("must include v1"),
            "{}",
            refused.message
        );
        webhook["admissionReviewVersions"] = json!(["v1beta1", "v1"]);
        f.create(kind, None, config("c", &[webhook])).await.unwrap();
        create_map(&f, "a").await.unwrap();
    }
    assert_eq!(server.requests().len(), 2);
}

/// A CA bundle of an authority that signed nothing.
fn unrelated_ca() -> String {
    let validity = Validity {
        not_before: now() - 60,
        not_after: now() + 3600,
    };
    let (authority, _) =
        CertificateAuthority::generate(KeyType::DEFAULT, "other", validity).unwrap();
    STANDARD.encode(pem_encode("CERTIFICATE", authority.certificate()))
}

#[tokio::test(start_paused = true)]
async fn a_slow_webhook_times_out() {
    let server = Server::start(Duration::from_secs(5), allow()).await;
    let f = fixture(&server).await;
    let mut webhook = server.webhook("slow.example.com", "/x");
    webhook["timeoutSeconds"] = 2.into();
    f.create(&VALIDATING, None, config("v", &[webhook]))
        .await
        .unwrap();
    let refused = create_map(&f, "a").await.unwrap_err();
    assert_eq!(
        refused.message,
        "Internal error occurred: failed calling webhook \"slow.example.com\": failed to call \
         webhook: Post \"https://hook.default.svc:443/x?timeout=2s\": context deadline exceeded"
    );
}

#[tokio::test]
async fn webhooks_are_selected_by_rules_and_selectors() {
    let server = Server::start(
        Duration::ZERO,
        Arc::new(|_, _| json!({"allowed": false, "status": {"message": "called"}})),
    )
    .await;
    let called = |result: Result<Value, Status>| match result {
        Ok(_) => false,
        Err(status) => {
            assert!(status.message.ends_with("called"), "{}", status.message);
            true
        }
    };
    let cases: Vec<(&str, Change, bool)> = vec![
        ("as configured", Box::new(|_| {}), true),
        (
            "other operation",
            Box::new(|w| w["rules"][0]["operations"] = json!(["DELETE"])),
            false,
        ),
        (
            "every operation",
            Box::new(|w| w["rules"][0]["operations"] = json!(["*"])),
            true,
        ),
        (
            "other group",
            Box::new(|w| w["rules"][0]["apiGroups"] = json!(["apps"])),
            false,
        ),
        (
            "other version",
            Box::new(|w| w["rules"][0]["apiVersions"] = json!(["v2"])),
            false,
        ),
        (
            "other resource",
            Box::new(|w| w["rules"][0]["resources"] = json!(["secrets"])),
            false,
        ),
        (
            "subresource only",
            Box::new(|w| w["rules"][0]["resources"] = json!(["configmaps/status"])),
            false,
        ),
        (
            "all resources",
            Box::new(|w| w["rules"][0]["resources"] = json!(["*"])),
            true,
        ),
        (
            "all with subresources",
            Box::new(|w| w["rules"][0]["resources"] = json!(["*/*"])),
            true,
        ),
        (
            "cluster scope",
            Box::new(|w| w["rules"][0]["scope"] = "Cluster".into()),
            false,
        ),
        (
            "namespaced scope",
            Box::new(|w| w["rules"][0]["scope"] = "Namespaced".into()),
            true,
        ),
        (
            "namespace selected",
            Box::new(|w| {
                w["namespaceSelector"] =
                    json!({"matchLabels": {"kubernetes.io/metadata.name": "default"}});
            }),
            true,
        ),
        (
            "namespace not selected",
            Box::new(|w| w["namespaceSelector"] = json!({"matchLabels": {"team": "a"}})),
            false,
        ),
        (
            "object selected",
            Box::new(|w| w["objectSelector"] = json!({"matchLabels": {"app": "x"}})),
            true,
        ),
        (
            "object not selected",
            Box::new(|w| {
                w["objectSelector"] =
                    json!({"matchExpressions": [{"key": "app", "operator": "DoesNotExist"}]});
            }),
            false,
        ),
    ];
    for (case, change, expected) in cases {
        let f = fixture(&server).await;
        let mut webhook = server.webhook("w.example.com", "/x");
        change(&mut webhook);
        f.create(&VALIDATING, None, config("v", &[webhook]))
            .await
            .unwrap();
        let mut body = map("a");
        body["metadata"]["labels"] = json!({"app": "x"});
        let result = f.create(&CONFIGMAPS, Some("default"), body).await;
        assert_eq!(called(result), expected, "{case}");
    }
}

#[tokio::test]
async fn webhooks_never_see_admission_configuration() {
    let server = Server::start(
        Duration::ZERO,
        Arc::new(|_, _| json!({"allowed": false, "status": {"message": "called"}})),
    )
    .await;
    let f = fixture(&server).await;
    let mut webhook = server.webhook("all.example.com", "/x");
    webhook["rules"] = json!([{"operations": ["*"], "apiGroups": ["*"], "apiVersions": ["*"], "resources": ["*/*"]}]);
    f.create(&VALIDATING, None, config("v", &[webhook.clone()]))
        .await
        .unwrap();
    f.create(&MUTATING, None, config("m", &[webhook.clone()]))
        .await
        .unwrap();
    // The configurations stay repairable although the webhook refuses everything.
    f.create(&VALIDATING, None, config("v2", &[webhook]))
        .await
        .unwrap();
    f.delete(&VALIDATING, None, "v2").await.unwrap();
    assert!(create_map(&f, "a").await.is_err());
    f.delete(&VALIDATING, None, "v").await.unwrap();
    f.delete(&MUTATING, None, "m").await.unwrap();
    create_map(&f, "a").await.unwrap();
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn a_dry_run_only_reaches_webhooks_without_side_effects() {
    let server = Server::start(Duration::ZERO, allow()).await;
    let dry = WriteOptions {
        dry_run: true,
        ..WriteOptions::default()
    };
    let scope = v8s_api::ident::ResourceScope::namespaced(CONFIGMAPS.clone(), "default");
    // The API stores no other value for a v1 webhook.
    for side_effects in ["None", "NoneOnDryRun"] {
        let f = fixture(&server).await;
        let mut webhook = server.webhook("w.example.com", "/x");
        webhook["sideEffects"] = side_effects.into();
        f.create(&VALIDATING, None, config("v", &[webhook]))
            .await
            .unwrap();
        f.registry
            .create(&f.user, &scope, map("a").to_string().as_bytes(), &dry)
            .await
            .unwrap();
        assert_eq!(server.requests().last().unwrap().1["dryRun"], true);
    }
}

#[tokio::test]
async fn mutating_webhooks_run_in_name_order_and_are_reinvoked_when_needed() {
    // Each webhook appends its letter to data.trace; "first" only once it has not yet.
    let server = Server::start(
        Duration::ZERO,
        Arc::new(|path, request| {
            let trace = request["object"]["data"]["trace"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            let letter = &path[1..];
            if letter == "a" && trace.matches('a').count() >= 2 {
                return json!({"allowed": true});
            }
            patch(
                &json!([{"op": "add", "path": "/data/trace", "value": format!("{trace}{letter}")}]),
            )
        }),
    )
    .await;
    let f = fixture(&server).await;
    let mut first = server.webhook("a.example.com", "/a");
    first["reinvocationPolicy"] = "IfNeeded".into();
    let never = server.webhook("b.example.com", "/b");
    // Created out of order; the configuration names decide.
    f.create(&MUTATING, None, config("2-second", &[never]))
        .await
        .unwrap();
    f.create(&MUTATING, None, config("1-first", &[first]))
        .await
        .unwrap();
    let created = create_map(&f, "a").await.unwrap();
    // a, then b; b changed the object after a saw it, so a runs once more, b does not.
    assert_eq!(created["data"]["trace"], "aba");
    let paths: Vec<String> = server
        .requests()
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    assert_eq!(paths, ["/a", "/b", "/a"]);
}

#[tokio::test]
async fn invalid_answers_are_call_failures() {
    let server = Server::start(
        Duration::ZERO,
        Arc::new(|path, _| match path {
            "/uid" => json!({"allowed": true, "uid": "other"}),
            "/patch-without-type" => json!({"allowed": true, "patch": STANDARD.encode("[]")}),
            "/patch-type" => {
                json!({"allowed": true, "patch": STANDARD.encode("[]"), "patchType": "Merge"})
            }
            "/type-without-patch" => json!({"allowed": true, "patchType": "JSONPatch"}),
            _ => patch(&json!([{"op": "remove", "path": "/data/absent"}])),
        }),
    )
    .await;
    for (kind, path, expected) in [
        (
            &VALIDATING,
            "/uid",
            "received invalid webhook response: expected response.uid=",
        ),
        (
            &MUTATING,
            "/patch-without-type",
            "received invalid webhook response: webhook returned response.patch but not response.patchType",
        ),
        (
            &MUTATING,
            "/patch-type",
            "received invalid webhook response: webhook returned invalid response.patchType of \"Merge\"",
        ),
        (
            &MUTATING,
            "/type-without-patch",
            "received invalid webhook response: webhook returned response.patchType but not response.patch",
        ),
        (
            &VALIDATING,
            "/patch",
            "received invalid webhook response: validating webhook may not return response.patch",
        ),
    ] {
        let f = fixture(&server).await;
        f.create(
            kind,
            None,
            config("c", &[server.webhook("w.example.com", path)]),
        )
        .await
        .unwrap();
        let refused = create_map(&f, "a").await.unwrap_err();
        let expected = format!(
            "Internal error occurred: failed calling webhook \"w.example.com\": {expected}"
        );
        assert!(
            refused.message.starts_with(&expected),
            "{}",
            refused.message
        );
    }
    // A patch that does not apply is the server's error, whatever the failure policy.
    let f = fixture(&server).await;
    let mut webhook = server.webhook("w.example.com", "/bad-patch");
    webhook["failurePolicy"] = "Ignore".into();
    f.create(&MUTATING, None, config("c", &[webhook]))
        .await
        .unwrap();
    assert_eq!(create_map(&f, "a").await.unwrap_err().code, 500);
}

#[tokio::test]
async fn validating_webhooks_are_asked_concurrently() {
    let server = Server::start(Duration::from_millis(300), allow()).await;
    let f = fixture(&server).await;
    let webhooks = (0..4)
        .map(|i| server.webhook(&format!("w{i}.example.com"), "/x"))
        .collect::<Vec<_>>();
    f.create(&VALIDATING, None, config("v", &webhooks))
        .await
        .unwrap();
    let started = std::time::Instant::now();
    create_map(&f, "a").await.unwrap();
    assert_eq!(server.requests().len(), 4);
    assert!(
        started.elapsed() < Duration::from_millis(1000),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_webhook_by_url_is_verified_against_its_bundle() {
    let server = Server::start(Duration::ZERO, allow()).await;
    let f = fixture(&server).await;
    let mut webhook = server.webhook("url.example.com", "/x");
    webhook["clientConfig"] = json!({
        "url": format!("https://localhost:{}/by-url", server.address.port()),
        "caBundle": server.ca_bundle,
    });
    f.create(&VALIDATING, None, config("v", &[webhook]))
        .await
        .unwrap();
    create_map(&f, "a").await.unwrap();
    assert_eq!(server.requests()[0].0, "/by-url");
}

/// The answer to creating a ConfigMap behind a webhook at `client_config`.
async fn create_behind(server: &Server, client_config: Value) -> Result<Value, Status> {
    let f = fixture(server).await;
    let mut webhook = server.webhook("w.example.com", "/x");
    webhook["clientConfig"] = client_config;
    f.create(&VALIDATING, None, config("v", &[webhook]))
        .await
        .unwrap();
    create_map(&f, "a").await
}

#[tokio::test]
async fn a_bundle_that_is_the_webhooks_own_certificate_trusts_that_certificate_only() {
    let server = Server::start(Duration::ZERO, allow()).await;
    let service = json!({"namespace": "default", "name": "hook", "path": "/x"});
    let by_service = |bundle: &str| json!({"service": service, "caBundle": bundle});
    let refusal = |reason: &str| format!("tls: invalid peer certificate: {reason}");

    create_behind(&server, by_service(&server.own_bundle))
        .await
        .unwrap();
    create_behind(&server, by_service(&server.ca_bundle))
        .await
        .unwrap();
    assert_eq!(server.requests().len(), 2);

    let refused = create_behind(&server, by_service(&server.sibling_bundle))
        .await
        .unwrap_err();
    assert!(
        refused.message.ends_with(&refusal("UnknownIssuer")),
        "{}",
        refused.message
    );

    // The certificate names `localhost`, not the address.
    let by_address = json!({
        "url": format!("https://127.0.0.1:{}/x", server.address.port()),
        "caBundle": server.own_bundle,
    });
    let refused = create_behind(&server, by_address).await.unwrap_err();
    assert!(
        refused.message.ends_with(&refusal("NotValidForName")),
        "{}",
        refused.message
    );

    let expired = Validity {
        not_before: now() - 7200,
        not_after: now() - 3600,
    };
    let server = Server::start_with_certificate(Duration::ZERO, allow(), expired).await;
    let refused = create_behind(&server, by_service(&server.own_bundle))
        .await
        .unwrap_err();
    assert!(
        refused.message.ends_with(&refusal("Expired")),
        "{}",
        refused.message
    );
    assert_eq!(server.requests(), []);
}

#[tokio::test]
async fn match_conditions_decide_whether_a_webhook_is_called() {
    let server = Server::start(
        Duration::ZERO,
        Arc::new(|_, _| json!({"allowed": false, "status": {"message": "refused"}})),
    )
    .await;
    let f = fixture(&server).await;
    let conditional = |name: &str, expression: &str, failure_policy: &str| {
        let mut webhook = server.webhook(name, "/check");
        webhook["matchConditions"] = json!([
            {"name": "not-exempt", "expression": "object.metadata.name != 'exempt'"},
            {"name": "second", "expression": expression},
        ]);
        webhook["failurePolicy"] = failure_policy.into();
        webhook
    };
    f.create(
        &VALIDATING,
        None,
        config(
            "v",
            &[conditional(
                "check.example.com",
                "request.operation == 'CREATE' && !authorizer.path('/healthz').check('get').allowed()",
                "Fail",
            )],
        ),
    )
    .await
    .unwrap();
    create_map(&f, "exempt").await.unwrap();
    assert_eq!(server.requests().len(), 0);
    assert!(
        create_map(&f, "a")
            .await
            .unwrap_err()
            .message
            .contains("refused")
    );
    assert_eq!(server.requests().len(), 1);

    // A condition that fails refuses the request, or skips a webhook that fails open.
    f.delete(&VALIDATING, None, "v").await.unwrap();
    f.create(
        &VALIDATING,
        None,
        config(
            "v",
            &[
                conditional("open.example.com", "object.absent == 1", "Ignore"),
                conditional("closed.example.com", "object.absent == 1", "Fail"),
            ],
        ),
    )
    .await
    .unwrap();
    let refused = create_map(&f, "b").await.unwrap_err();
    assert_eq!(refused.code, 403);
    assert!(
        refused.message.contains("no such key: absent"),
        "{}",
        refused.message
    );
    assert_eq!(server.requests().len(), 1);

    // One that is given up says nothing: the webhook is asked.
    f.delete(&VALIDATING, None, "v").await.unwrap();
    let endless = conditional("open.example.com", GIVEN_UP, "Ignore");
    f.create(&VALIDATING, None, config("v", &[endless]))
        .await
        .unwrap();
    let refused = create_map(&f, "c").await.unwrap_err();
    assert!(refused.message.contains("refused"), "{}", refused.message);
    assert_eq!(server.requests().len(), 2);
}

static AUTOSCALERS_V1: GroupVersionResource =
    GroupVersionResource::from_static("autoscaling", "v1", "horizontalpodautoscalers");

fn autoscaler(name: &str) -> Value {
    json!({
        "apiVersion": "autoscaling/v1",
        "kind": "HorizontalPodAutoscaler",
        "metadata": {"name": name},
        "spec": {
            "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "d"},
            "maxReplicas": 3,
        },
    })
}

fn of_autoscalers_v2(mut webhook: Value) -> Value {
    webhook["rules"] = json!([{
        "operations": ["CREATE"],
        "apiGroups": ["autoscaling"],
        "apiVersions": ["v2"],
        "resources": ["horizontalpodautoscalers"],
    }]);
    webhook
}

#[tokio::test]
async fn a_rule_on_another_version_selects_the_request_and_sees_it_converted() {
    let server = Server::start(
        Duration::ZERO,
        Arc::new(|path, _| match path {
            "/mutate" => patch(&json!([
                {"op": "replace", "path": "/spec/maxReplicas", "value": 5},
            ])),
            _ => json!({"allowed": true}),
        }),
    )
    .await;
    let f = fixture(&server).await;
    f.create(
        &MUTATING,
        None,
        config(
            "m",
            &[of_autoscalers_v2(
                server.webhook("mutate.example.com", "/mutate"),
            )],
        ),
    )
    .await
    .unwrap();
    f.create(
        &VALIDATING,
        None,
        config(
            "v",
            &[of_autoscalers_v2(
                server.webhook("check.example.com", "/check"),
            )],
        ),
    )
    .await
    .unwrap();

    let created = f
        .create(&AUTOSCALERS_V1, Some("default"), autoscaler("a"))
        .await
        .unwrap();
    assert_eq!(created["apiVersion"], "autoscaling/v1");
    assert_eq!(created["spec"]["maxReplicas"], 5);

    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    for (path, request) in &requests {
        assert_eq!(request["kind"]["version"], "v2", "{path}");
        assert_eq!(request["resource"]["version"], "v2", "{path}");
        assert_eq!(request["requestKind"]["version"], "v1", "{path}");
        assert_eq!(request["requestResource"]["version"], "v1", "{path}");
        assert_eq!(request["object"]["apiVersion"], "autoscaling/v2", "{path}");
    }
    let checked = &requests[1].1["object"];
    assert_eq!(checked["spec"]["maxReplicas"], 5);
}

#[tokio::test]
async fn an_exact_match_policy_ignores_other_versions() {
    let server = Server::start(
        Duration::ZERO,
        Arc::new(|_, _| json!({"allowed": false, "status": {"message": "called"}})),
    )
    .await;
    let f = fixture(&server).await;
    let mut webhook = of_autoscalers_v2(server.webhook("check.example.com", "/check"));
    webhook["matchPolicy"] = "Exact".into();
    f.create(&VALIDATING, None, config("v", &[webhook.clone()]))
        .await
        .unwrap();
    f.create(&AUTOSCALERS_V1, Some("default"), autoscaler("exact"))
        .await
        .unwrap();

    webhook["matchPolicy"] = "Equivalent".into();
    f.update(&VALIDATING, None, config("v", &[webhook]))
        .await
        .unwrap();
    let refused = f
        .create(&AUTOSCALERS_V1, Some("default"), autoscaler("equivalent"))
        .await
        .unwrap_err();
    assert!(refused.message.ends_with("called"), "{}", refused.message);
}

fn with_token(token: &str) -> Arc<Identity> {
    let identity = Identity::default();
    identity.set_token(token).unwrap();
    Arc::new(identity)
}

#[tokio::test]
async fn a_webhook_is_shown_the_user_that_is_for_it() {
    let server = Server::start(Duration::ZERO, allow()).await;
    let f = fixture_with(&server, || WebhookUsers {
        by_server: [("hook.default.svc".to_owned(), with_token("hook"))].into(),
        current: None,
    })
    .await;
    let port = server.address.port();
    let mut by_url = server.webhook("url.example.com", "/");
    by_url["clientConfig"] = json!({
        "url": format!("https://localhost:{port}/"),
        "caBundle": server.ca_bundle,
    });
    let webhooks = [server.webhook("service.example.com", "/"), by_url];
    f.create(&MUTATING, None, config("m", &webhooks))
        .await
        .unwrap();
    create_map(&f, "a").await.unwrap();
    assert_eq!(
        *server.authorizations.lock().unwrap(),
        [Some("Bearer hook".to_owned()), None]
    );
}

async fn image_policy(server: &Server, policy: &Value) -> Fixture {
    let (settings, endpoint) = image_policy_of(server, policy);
    let client = Arc::new(Client::new(Arc::new(ToAddress(server.address))));
    let plugin = ImagePolicyWebhook::new(settings, endpoint, client);
    Fixture::new(vec![Step::asynchronous(plugin)]).await
}

fn image_policy_of(server: &Server, policy: &Value) -> (ImagePolicyWebhookConfiguration, Endpoint) {
    let mut file = json!({"imagePolicy": {"kubeConfigFile": "/unread", "retryBackoff": 1}});
    for (key, value) in policy.as_object().unwrap() {
        file["imagePolicy"][key] = value.clone();
    }
    let authority = STANDARD.decode(&server.ca_bundle).unwrap();
    let trust = CertificateDer::from_pem_slice(&authority).unwrap();
    let backend = Backend {
        host: "localhost".to_owned(),
        port: server.address.port(),
        path: "/images".to_owned(),
        server_name: "localhost".try_into().unwrap(),
        trust: TrustBundle::new([trust]).unwrap(),
        identity: with_token("images"),
    };
    let settings = ImagePolicyWebhookConfiguration::from_value(file).unwrap();
    (settings, Endpoint::of(backend).unwrap())
}

/// Allows every image but those called `bad`.
fn no_bad_images() -> Handler {
    Arc::new(|_, spec| {
        let images = spec["containers"].as_array().unwrap();
        if images.iter().any(|container| container["image"] == "bad") {
            json!({"allowed": false, "reason": "not allowed"})
        } else {
            json!({"allowed": true, "auditAnnotations": {"seen": "yes", "not a name": "x"}})
        }
    })
}

fn pod_with(name: &str, init: &str, image: &str) -> Value {
    let mut body = pod(name);
    body["spec"]["initContainers"] = json!([{"name": "i", "image": init}]);
    body["spec"]["containers"][0]["image"] = image.into();
    body
}

#[tokio::test]
async fn images_are_reviewed_once_for_as_long_as_an_answer_holds() {
    let server = Server::start(Duration::ZERO, no_bad_images()).await;
    let f = image_policy(&server, &json!({"denyTTL": -1})).await;
    let mut body = pod_with("a", "init", "good");
    body["metadata"]["annotations"] = json!({
        "my.image-policy.k8s.io/ticket": "1",
        "other": "2",
    });
    let scope = v8s_api::ident::ResourceScope::namespaced(PODS.clone(), "default");
    let written = f
        .registry
        .create(
            &f.user,
            &scope,
            body.to_string().as_bytes(),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        written.audit_annotations,
        [(
            "imagepolicywebhook.image-policy.k8s.io/seen".to_owned(),
            "yes".to_owned()
        )]
    );
    assert_eq!(
        server.requests(),
        [(
            "/images".to_owned(),
            json!({
                "containers": [{"image": "init"}, {"image": "good"}],
                "annotations": {"my.image-policy.k8s.io/ticket": "1"},
                "namespace": "default",
            })
        )]
    );
    assert_eq!(
        server.authorizations.lock().unwrap()[0].as_deref(),
        Some("Bearer images")
    );

    body["metadata"]["name"] = "b".into();
    f.create(&PODS, Some("default"), body).await.unwrap();
    assert_eq!(server.requests().len(), 1);

    for (name, init, image) in [
        ("c", "bad", "good"),
        ("d", "good", "bad"),
        ("d", "good", "bad"),
    ] {
        let refused = f
            .create(&PODS, Some("default"), pod_with(name, init, image))
            .await
            .unwrap_err();
        assert_eq!(refused.code, 403);
        assert_eq!(
            refused.message,
            format!(
                "pods \"{name}\" is forbidden: image policy webhook backend denied one or more \
                 images: not allowed"
            )
        );
    }
    assert_eq!(server.requests().len(), 4);
}

#[tokio::test]
async fn without_an_answer_the_configured_default_decides() {
    let failing: Handler = Arc::new(|_, _| json!({"code": 500, "allowed": true}));
    let server = Server::start(Duration::ZERO, failing).await;
    let closed = image_policy(&server, &json!({})).await;
    let refused = closed
        .create(&PODS, Some("default"), pod("p"))
        .await
        .unwrap_err();
    assert_eq!(refused.code, 403);
    assert!(refused.message.contains("status 500"), "{refused:?}");
    assert_eq!(server.requests().len(), 5);

    let open = image_policy(&server, &json!({"defaultAllow": true})).await;
    let scope = v8s_api::ident::ResourceScope::namespaced(PODS.clone(), "default");
    let written = open
        .registry
        .create(
            &open.user,
            &scope,
            pod("p").to_string().as_bytes(),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        written.audit_annotations,
        [(
            "imagepolicywebhook.image-policy.k8s.io/failed-open".to_owned(),
            "true".to_owned()
        )]
    );

    let denied: Handler = Arc::new(|_, _| json!({"code": 403}));
    let server = Server::start(Duration::ZERO, denied).await;
    let closed = image_policy(&server, &json!({})).await;
    assert!(
        closed
            .create(&PODS, Some("default"), pod("p"))
            .await
            .is_err()
    );
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn webhooks_in_files_are_called_in_the_configured_order() {
    let server = Server::start(Duration::ZERO, allow()).await;
    let files = Files::new("webhooks");
    let manifest = |client_config: Value, resource: &str, group: &str| {
        let mut webhook = server.webhook("file.example.com", "/");
        webhook["clientConfig"] = client_config;
        webhook["rules"][0]["resources"] = json!([resource]);
        webhook["rules"][0]["apiGroups"] = json!([group]);
        let mut object = config("m.static.k8s.io", &[webhook]);
        object["apiVersion"] = "admissionregistration.k8s.io/v1".into();
        object["kind"] = "MutatingWebhookConfiguration".into();
        object.to_string()
    };
    let by_url = json!({
        "url": format!("https://localhost:{}/file", server.address.port()),
        "caBundle": server.ca_bundle,
    });
    let settings = |order: &str| {
        WebhookConfiguration::from_value(json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "WebhookAdmissionConfiguration",
            "staticManifestsDir": files.0,
            "staticOrder": order,
        }))
    };
    files.write("a.json", &manifest(by_url.clone(), "configmaps", ""));
    for (order, expected) in [
        ("StaticFirst", ["/file", "/a", "/z"]),
        ("ByName", ["/a", "/file", "/z"]),
        ("StaticLast", ["/a", "/z", "/file"]),
    ] {
        let settings = settings(order).unwrap();
        let f = fixture_from(&server, &settings, WebhookUsers::default)
            .await
            .unwrap();
        for name in ["z", "a"] {
            let webhook = server.webhook("stored.example.com", &format!("/{name}"));
            f.create(&MUTATING, None, config(name, &[webhook]))
                .await
                .unwrap();
        }
        let before = server.requests().len();
        create_map(&f, "a").await.unwrap();
        let requests = server.requests();
        let paths: Vec<&str> = requests[before..].iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(paths, expected, "{order}");
    }
    assert!(settings("Other").is_err());

    // Unlike webhooks of the API, those in files see writes of webhook configurations.
    let group = "admissionregistration.k8s.io";
    let resource = "validatingwebhookconfigurations";
    files.write("a.json", &manifest(by_url.clone(), resource, group));
    let settings = settings("StaticFirst").unwrap();
    let f = fixture_from(&server, &settings, WebhookUsers::default)
        .await
        .unwrap();
    let before = server.requests().len();
    f.create(&VALIDATING, None, config("v", &[])).await.unwrap();
    assert_eq!(server.requests().len(), before + 1);

    let old = manifest(by_url, "configmaps", "").replace(
        r#""admissionReviewVersions":["v1"]"#,
        r#""admissionReviewVersions":["v1beta1"]"#,
    );
    files.write("a.json", &old);
    let refused = fixture_from(&server, &settings, WebhookUsers::default)
        .await
        .err()
        .unwrap();
    assert!(refused.contains("must include v1"), "{refused}");

    let service = json!({"service": {"namespace": "default", "name": "hook"}});
    files.write("a.json", &manifest(service, "configmaps", ""));
    let refused = fixture_from(&server, &settings, WebhookUsers::default)
        .await
        .err()
        .unwrap();
    assert!(
        refused.contains("clientConfig.url is required"),
        "{refused}"
    );
}

/// A webhook of the Service that never takes a connection.
fn silent(server: &Server) -> Value {
    let mut webhook = server.webhook("silent.example.com", "/");
    webhook["clientConfig"]["service"]["name"] = "silent".into();
    webhook
}

/// Calls of one target at a time, as the client has it for tests.
const CALLS: usize = 4;

pub(super) async fn metrics_of(f: &Fixture) -> String {
    let endpoint = crate::metrics::Endpoint::new(f.registry.clone(), None);
    let checks = crate::health::HealthChecks::default();
    let headers = http::HeaderMap::new();
    let response = endpoint.respond("/metrics", &headers, &checks).unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(body.to_vec()).unwrap()
}

fn names(server: &Server) -> Vec<String> {
    let requests = server.requests();
    let names = requests
        .iter()
        .map(|(_, request)| request["name"].as_str().unwrap().to_owned());
    let mut names: Vec<String> = names.collect();
    names.sort();
    names
}

#[tokio::test(start_paused = true)]
async fn a_webhook_that_never_answers_delays_and_keeps_nothing_from_another() {
    static LEASES: GroupVersionResource =
        GroupVersionResource::from_static("coordination.k8s.io", "v1", "leases");
    let everything = json!([{
        "operations": ["*"],
        "apiGroups": ["*"],
        "apiVersions": ["*"],
        "resources": ["*"],
    }]);
    // A mutating webhook is not asked about what the one before it refused.
    for (kind, failed_open, step, failures) in [
        (&VALIDATING, "failed-open.validating", "validating", 10.0),
        (&MUTATING, "failed-open.mutation", "admit", 9.0),
    ] {
        let judge: Handler = Arc::new(|_, request| json!({"allowed": request["name"] != "bad"}));
        let server = Server::start(Duration::ZERO, judge).await;
        let client = Client::new(Arc::new(InMemory::new(&server)));
        let f = fixture_through(
            client,
            &WebhookConfiguration::default(),
            WebhookUsers::default,
        )
        .await
        .unwrap();
        let mut webhooks = [
            server.webhook("judge.example.com", "/judge"),
            silent(&server),
        ];
        for webhook in &mut webhooks {
            webhook["failurePolicy"] = "Ignore".into();
            webhook["rules"] = everything.clone();
            webhook["timeoutSeconds"] = 10.into();
        }
        f.create(kind, None, config("c", &webhooks)).await.unwrap();

        // Twice as many as may call the dead one at a time.
        let maps: Vec<String> = (0..2 * CALLS).map(|i| format!("m{i}")).collect();
        let started = tokio::time::Instant::now();
        let lease = json!({"metadata": {"name": "n1"}, "spec": {"holderIdentity": "n1"}});
        let writes = tokio::join!(
            create_map(&f, &maps[0]),
            create_map(&f, &maps[1]),
            create_map(&f, &maps[2]),
            create_map(&f, &maps[3]),
            create_map(&f, &maps[4]),
            create_map(&f, &maps[5]),
            create_map(&f, &maps[6]),
            create_map(&f, &maps[7]),
            create_map(&f, "bad"),
            f.create(&LEASES, Some("default"), lease),
        );
        assert_eq!(started.elapsed().as_secs(), 10);
        let (a, b, c, d, e, g, h, i, bad, lease) = writes;
        for written in [a, b, c, d, e, g, h, i, lease] {
            written.unwrap();
        }
        let refused = bad.unwrap_err();
        assert!(
            refused.message.contains("\"judge.example.com\" denied"),
            "{}",
            refused.message
        );
        let mut expected = maps.clone();
        expected.extend(["bad".to_owned(), "n1".to_owned()]);
        expected.sort();
        assert_eq!(names(&server), expected);
        let metrics = metrics_of(&f).await;
        for (family, labels) in [
            ("fail_open_total", &[("type", step)][..]),
            (
                "request_total",
                &[("type", step), ("code", "503"), ("rejected", "false")],
            ),
        ] {
            let counted = v8s_metrics::parse(&metrics)
                .map(Result::unwrap)
                .find(|sample| {
                    sample.name == format!("apiserver_admission_webhook_{family}")
                        && sample.label("name") == Some("silent.example.com")
                        && labels.iter().all(|(k, v)| sample.label(k) == Some(*v))
                });
            assert_eq!(counted.unwrap().value, failures, "{family} {step}");
        }

        let scope = v8s_api::ident::ResourceScope::namespaced(CONFIGMAPS.clone(), "default");
        let written = f
            .registry
            .create(
                &f.user,
                &scope,
                map("noted").to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
        let noted = written
            .audit_annotations
            .iter()
            .any(|(key, webhook)| key.starts_with(failed_open) && webhook == "silent.example.com");
        assert!(noted, "{:?}", written.audit_annotations);
    }
}

#[tokio::test(start_paused = true)]
async fn webhooks_of_one_target_share_its_calls() {
    let server = Server::start(Duration::ZERO, allow()).await;
    let dialer = InMemory::new(&server);
    let dialed = Arc::clone(&dialer.waiting);
    let client = Client::new(Arc::new(dialer));
    let endpoint = |webhook: &Value, path: &str| {
        let mut config = webhook["clientConfig"].clone();
        config["service"]["path"] = path.into();
        Endpoint::parse(&config, &WebhookUsers::default()).unwrap()
    };
    let dead = silent(&server);
    let (one, other) = (endpoint(&dead, "/one"), endpoint(&dead, "/other"));
    let healthy = endpoint(&server.webhook("w.example.com", "/"), "/");
    let made = AtomicUsize::new(0);
    let call = async |endpoint: &Endpoint| {
        let started = tokio::time::Instant::now();
        let body = || {
            made.fetch_add(1, Ordering::SeqCst);
            Bytes::new()
        };
        let timeout = Duration::from_secs(5);
        let failed = client.post(endpoint, timeout, body).await.unwrap_err();
        assert!(
            failed.to_string().ends_with("context deadline exceeded"),
            "{failed}"
        );
        assert!(!failed.is_transient);
        assert_eq!(started.elapsed().as_secs(), 5);
    };
    let meanwhile = async {
        dialed
            .acquire_many(u32::try_from(CALLS).unwrap())
            .await
            .unwrap()
            .forget();
        let review = || Bytes::from(json!({"request": {"uid": "1"}}).to_string());
        let timeout = Duration::from_secs(5);
        client.post(&healthy, timeout, review).await.unwrap();
    };
    tokio::join!(
        call(&one),
        call(&other),
        call(&one),
        call(&other),
        call(&one),
        call(&other),
        meanwhile,
    );
    // Those that waited all their time were never sent, and nothing was made to be sent.
    assert_eq!(dialed.available_permits(), 0);
    assert_eq!(made.load(Ordering::SeqCst), CALLS);
}

#[tokio::test(start_paused = true)]
async fn a_call_ends_with_the_time_of_its_request() {
    let server = Server::start(Duration::ZERO, allow()).await;
    let client = Client::new(Arc::new(InMemory::new(&server)));
    let config = silent(&server)["clientConfig"].take();
    let endpoint = Endpoint::parse(&config, &WebhookUsers::default()).unwrap();
    let started = tokio::time::Instant::now();
    let call = client.post(&endpoint, Duration::from_secs(30), Bytes::new);
    let failed = crate::limits::due_in(Duration::from_secs(3), call).await;
    assert!(failed.is_err());
    assert!(started.elapsed() <= Duration::from_secs(3) + Duration::from_millis(1));
}

#[tokio::test(start_paused = true)]
async fn an_image_policy_that_takes_no_more_calls_does_not_answer() {
    for (allows, code) in [(true, None), (false, Some(403))] {
        let server = Server::start(Duration::ZERO, no_bad_images()).await;
        let dialer = InMemory::new(&server);
        let dialed = Arc::clone(&dialer.waiting);
        let client = Arc::new(Client::new(Arc::new(dialer)));
        let (settings, _) = image_policy_of(&server, &json!({"defaultAllow": allows}));
        let config = silent(&server)["clientConfig"].take();
        let endpoint = Endpoint::parse(&config, &WebhookUsers::default()).unwrap();
        let others = endpoint.clone();
        let plugin = ImagePolicyWebhook::new(settings, endpoint, Arc::clone(&client));
        let f = Fixture::new(vec![Step::asynchronous(plugin)]).await;
        let hour = Duration::from_secs(3600);
        let other = || client.post(&others, hour, Bytes::new);
        let asked = async {
            let calls = u32::try_from(CALLS).unwrap();
            dialed.acquire_many(calls).await.unwrap().forget();
            f.create(&PODS, Some("default"), pod("a")).await
        };
        let answer = tokio::select! {
            answer = asked => answer,
            // The clock runs on while the admitted pod is stored, and these may end then.
            // Had one ended before, the policy would have dialled.
            () = async {
                let _ = tokio::join!(other(), other(), other(), other());
                std::future::pending::<()>().await;
            } => unreachable!(),
        };
        assert_eq!(answer.err().map(|status| status.code), code);
        assert_eq!(dialed.available_permits(), 0);
    }
}

#[tokio::test]
async fn what_a_webhook_adds_is_of_the_type_of_its_field() {
    let server = Server::start(
        Duration::ZERO,
        Arc::new(|_, request| {
            let value = &request["object"]["metadata"]["annotations"]["value"];
            let value: Value = serde_json::from_str(value.as_str().unwrap()).unwrap();
            patch(&json!([
                {"op": "add", "path": "/spec/activeDeadlineSeconds", "value": value},
            ]))
        }),
    )
    .await;
    let f = fixture(&server).await;
    let mut hook = server.webhook("mutate.example.com", "/mutate");
    hook["rules"][0]["resources"] = json!(["pods"]);
    f.create(&MUTATING, None, config("m", &[hook]))
        .await
        .unwrap();
    for (at, (value, code)) in [
        ("80", None),
        ("80.0", Some(500)),
        ("\"80\"", Some(500)),
        ("99999999999999999999", Some(500)),
    ]
    .into_iter()
    .enumerate()
    {
        let mut body = pod(&format!("p{at}"));
        body["metadata"]["annotations"] = json!({"value": value});
        let created = f.create(&PODS, Some("default"), body).await;
        match code {
            Some(code) => {
                let refused = created.unwrap_err();
                assert_eq!(refused.code, code, "{value}: {}", refused.message);
            }
            None => assert_eq!(created.unwrap()["spec"]["activeDeadlineSeconds"], json!(80)),
        }
    }
}
