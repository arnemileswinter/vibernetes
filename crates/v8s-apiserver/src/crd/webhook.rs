//! Conversion webhooks: `ConversionReview` v1 over HTTPS to the URL or Service a
//! definition names, trusting the authorities of its CA bundle.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::header::{ACCEPT, CONTENT_TYPE};
use http::{Method, Request, Uri};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};
use v8s_api::status::Status;
use v8s_crypto::cert::TrustBundle;

use super::resource::Converter;
use super::{Converters, types};
use crate::egress::{Client, Destination, ServerTrust, ServiceResolver, lookup_host};
use crate::registry::ConvertFuture;
use crate::serve::{full, read_body};

/// How long one call may take, connecting included.
const TIMEOUT: Duration = Duration::from_secs(30);
/// Bytes of a response that are read; a response converts what one request carried.
const MAX_RESPONSE: usize = 64 << 20;
const JSON: &str = "application/json";
const REVIEW_API_VERSION: &str = "apiextensions.k8s.io/v1";
const REVIEW_KIND: &str = "ConversionReview";

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Review<'a> {
    api_version: Option<String>,
    kind: Option<String>,
    #[serde(borrow)]
    response: Option<Response<'a>>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Response<'a> {
    uid: Option<String>,
    result: Option<Outcome>,
    /// Read one by one: each may nest as deep as an object may, whatever is around it.
    #[serde(borrow)]
    converted_objects: Option<Vec<&'a RawValue>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Outcome {
    status: Option<String>,
    message: Option<String>,
}

/// The `count` objects of the answer to the review with this `uid`.
fn converted(answer: &[u8], uid: &str, count: usize) -> Result<Vec<Value>, String> {
    let review: Review<'_> = serde_json::from_slice(answer)
        .map_err(|e| format!("the response is not a ConversionReview, v1 is required: {e}"))?;
    let api_version = review.api_version.unwrap_or_default();
    let kind = review.kind.unwrap_or_default();
    if api_version != REVIEW_API_VERSION || kind != REVIEW_KIND {
        return Err(format!(
            "v1 is required: expected webhook response of {REVIEW_API_VERSION}, \
             Kind={REVIEW_KIND}, got {api_version}, Kind={kind}"
        ));
    }
    let Some(response) = review.response else {
        return Err("the ConversionReview has no response".to_owned());
    };
    let answered = response.uid.unwrap_or_default();
    if answered != uid {
        return Err(format!("expected response.uid={uid:?}, got {answered:?}"));
    }
    let outcome = response.result.unwrap_or_default();
    if outcome.status.as_deref() != Some("Success") {
        let message = outcome.message.unwrap_or_default();
        return Err(format!("the webhook reported a failure: {message}"));
    }
    let objects = response.converted_objects.unwrap_or_default();
    if objects.len() != count {
        return Err(format!(
            "expected {count} converted objects, got {}",
            objects.len()
        ));
    }
    let objects = objects.iter().enumerate().map(|(index, object)| {
        serde_json::from_str(object.get())
            .map_err(|e| format!("invalid converted object at index {index}: {e}"))
    });
    objects.collect()
}

/// Makes the converters of definitions, resolving Services through `resolver`.
pub struct WebhookConverters {
    resolver: Arc<dyn ServiceResolver>,
}

impl WebhookConverters {
    #[must_use]
    pub fn new(resolver: Arc<dyn ServiceResolver>) -> Self {
        Self { resolver }
    }
}

enum Callee {
    Url {
        host: String,
        port: u16,
    },
    Service {
        namespace: String,
        name: String,
        port: u16,
    },
}

struct Webhook {
    definition: String,
    callee: Callee,
    path: String,
    client: Client,
    resolver: Arc<dyn ServiceResolver>,
}

/// Answers every conversion with why the webhook cannot be called.
struct Unusable(String);

impl Converter for Unusable {
    fn convert<'a>(&'a self, _objects: Vec<Value>, _api_version: &'a str) -> ConvertFuture<'a> {
        Box::pin(async { Err(Status::internal_error(&self.0)) })
    }
}

fn build(
    definition: &str,
    conversion: &Value,
    resolver: &Arc<dyn ServiceResolver>,
) -> Result<Webhook, String> {
    let conversion: types::Conversion =
        serde_json::from_value(conversion.clone()).map_err(|e| e.to_string())?;
    let webhook = conversion.webhook.unwrap_or_default();
    let config = webhook.client_config.unwrap_or_default();
    let bundle = STANDARD
        .decode(config.ca_bundle.as_deref().unwrap_or_default())
        .map_err(|e| format!("caBundle: {e}"))?;
    // Without a bundle the webhook is verified against the authorities the system
    // trusts; where there are none it is not called.
    let trust = if bundle.is_empty() {
        TrustBundle::system()
            .map(ServerTrust::Bundle)
            .map_err(|e| format!("caBundle is empty: {e}"))?
    } else {
        ServerTrust::from_pem(&bundle).map_err(|e| e.to_string())?
    };
    let (callee, path, server_name, authority) = match (&config.url, &config.service) {
        (Some(url), _) => {
            let uri: Uri = url.parse().map_err(|e| format!("url: {e}"))?;
            let host = uri.host().ok_or("url: no host")?.to_owned();
            let path = uri.path_and_query().map_or("/", |p| p.as_str()).to_owned();
            let port = uri.port_u16().unwrap_or(443);
            (
                Callee::Url {
                    host: host.clone(),
                    port,
                },
                path,
                host,
                uri.authority().map(ToString::to_string).unwrap_or_default(),
            )
        }
        (None, Some(service)) => {
            let server_name = format!("{}.{}.svc", service.name, service.namespace);
            let port = u16::try_from(service.port.unwrap_or(443))
                .map_err(|_| "service.port is not a port".to_owned())?;
            let callee = Callee::Service {
                namespace: service.namespace.clone(),
                name: service.name.clone(),
                port,
            };
            let authority = format!("{server_name}:{port}");
            let path = service.path.clone().unwrap_or_else(|| "/".to_owned());
            (callee, path, server_name, authority)
        }
        (None, None) => return Err("clientConfig names neither a url nor a service".into()),
    };
    let client = Client::new(&trust, None, &server_name)
        .map_err(|e| e.to_string())?
        .with_authority(authority);
    Ok(Webhook {
        definition: definition.to_owned(),
        callee,
        path,
        client,
        resolver: Arc::clone(resolver),
    })
}

impl Converters for WebhookConverters {
    fn converter(&self, definition: &str, conversion: &Value) -> Arc<dyn Converter> {
        match build(definition, conversion, &self.resolver) {
            Ok(webhook) => Arc::new(webhook),
            Err(problem) => Arc::new(Unusable(format!(
                "conversion webhook for {definition} failed: {problem}"
            ))),
        }
    }
}

impl Webhook {
    async fn destination(&self) -> Result<Destination, String> {
        match &self.callee {
            Callee::Url { host, port } => lookup_host(host, *port)
                .await
                .map(Destination::from)
                .map_err(|e| e.to_string()),
            Callee::Service {
                namespace,
                name,
                port,
            } => self
                .resolver
                .resolve(namespace, name, *port)
                .await
                .map_err(|e| e.to_string()),
        }
    }

    async fn call(&self, objects: Vec<Value>, api_version: &str) -> Result<Vec<Value>, String> {
        let uid = v8s_crypto::random::uuid().map_err(|e| e.to_string())?;
        let count = objects.len();
        let review = json!({
            "kind": REVIEW_KIND,
            "apiVersion": REVIEW_API_VERSION,
            "request": {"uid": uid, "desiredAPIVersion": api_version, "objects": objects},
        });
        let body = serde_json::to_vec(&review).map_err(|e| e.to_string())?;
        let request = Request::builder()
            .method(Method::POST)
            .uri(self.path.as_str())
            .header(CONTENT_TYPE, JSON)
            .header(ACCEPT, JSON)
            .body(full(body))
            .map_err(|e| e.to_string())?;
        let destination = self.destination().await?;
        let response = self
            .client
            .send(destination, request)
            .await
            .map_err(|e| e.to_string())?;
        let status = response.status();
        let body = read_body(response.into_body(), MAX_RESPONSE)
            .await
            .map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!("the server answered {status}"));
        }
        converted(&body, &uid, count)
    }
}

impl Converter for Webhook {
    fn convert<'a>(&'a self, objects: Vec<Value>, api_version: &'a str) -> ConvertFuture<'a> {
        Box::pin(async move {
            let failed = |problem: String| {
                Status::internal_error(format!(
                    "conversion webhook for {} failed: {problem}",
                    self.definition
                ))
            };
            match tokio::time::timeout(TIMEOUT, self.call(objects, api_version)).await {
                Ok(result) => result.map_err(failed),
                Err(_) => Err(failed(format!("no answer within {} s", TIMEOUT.as_secs()))),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::net::{IpAddr, SocketAddr};
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    use http::Response;
    use hyper::body::Incoming;
    use hyper::server::conn::http2;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use rustls::server::{ClientHello, ResolvesServerCert};
    use rustls::sign::CertifiedKey;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use v8s_api::client::BoxFuture;
    use v8s_api::value::{MAX_DEPTH, height};
    use v8s_crypto::alg::KeyType;
    use v8s_crypto::cert::{CertificateAuthority, LeafSpec, TrustBundle, Usage, Validity};
    use v8s_crypto::key::PrivateKey;
    use v8s_crypto::tls::{certified_key, server_config};

    use super::*;
    use crate::egress::ResolveError;
    use crate::pki::pem_encode;
    use crate::serve::Body;

    fn validity() -> Validity {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let now = i64::try_from(now.as_secs()).unwrap();
        Validity {
            not_before: now - 60,
            not_after: now + 3600,
        }
    }

    fn authority() -> (CertificateAuthority, String) {
        let (issuer, _) =
            CertificateAuthority::generate(KeyType::DEFAULT, "webhook-ca", validity()).unwrap();
        let bundle = STANDARD.encode(pem_encode("CERTIFICATE", issuer.certificate()));
        (issuer, bundle)
    }

    #[derive(Debug)]
    struct Serving(Arc<CertifiedKey>);

    impl ResolvesServerCert for Serving {
        fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    /// Answers as the path asks: `/convert` sets the wanted version on every object,
    /// the other paths break the contract in one way each.
    fn answer(path: &str, review: &Value) -> Value {
        let request = &review["request"];
        let wanted = &request["desiredAPIVersion"];
        let mut converted: Vec<Value> = request["objects"]
            .as_array()
            .unwrap()
            .iter()
            .cloned()
            .map(|mut object| {
                object["apiVersion"] = wanted.clone();
                object
            })
            .collect();
        let mut uid = request["uid"].clone();
        let mut result = json!({"status": "Success"});
        match path {
            "/wrong-uid" => uid = "another".into(),
            "/short" => {
                converted.pop();
            }
            "/failure" => result = json!({"status": "Failure", "message": "no such version"}),
            _ => {}
        }
        let response = json!({"uid": uid, "result": result, "convertedObjects": converted});
        let api_version = match path {
            "/bare" => return json!({"response": response}),
            "/other-version" => "apiextensions.k8s.io/v1beta1",
            _ => REVIEW_API_VERSION,
        };
        json!({"kind": REVIEW_KIND, "apiVersion": api_version, "response": response})
    }

    type Reviews = Arc<Mutex<Vec<Value>>>;

    /// A webhook whose certificate `issuer` signed, for `name` and the loopback address.
    async fn serve(issuer: &CertificateAuthority, name: &str) -> (SocketAddr, Reviews) {
        let (addr, reviews, _) = serve_certified(issuer, name).await;
        (addr, reviews)
    }

    /// As [`serve`], with the webhook's certificate as a `caBundle`.
    async fn serve_certified(
        issuer: &CertificateAuthority,
        name: &str,
    ) -> (SocketAddr, Reviews, String) {
        let spec = LeafSpec {
            common_name: "webhook",
            organization: None,
            usage: Usage::Server,
            dns_names: &[name.to_owned()],
            ip_addresses: &[IpAddr::from([127, 0, 0, 1])],
        };
        let key = PrivateKey::generate(KeyType::DEFAULT).unwrap();
        let certificate = issuer.issue(&spec, key.public_key(), validity()).unwrap();
        let own = STANDARD.encode(pem_encode("CERTIFICATE", &certificate));
        let key = certified_key(vec![certificate], &key).unwrap();
        let clients = TrustBundle::new([issuer.certificate().clone()]).unwrap();
        let mut config = server_config(&clients, Arc::new(Serving(Arc::new(key)))).unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let reviews = Reviews::default();
        let seen = reviews.clone();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let (acceptor, seen) = (acceptor.clone(), seen.clone());
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let service = service_fn(move |request: http::Request<Incoming>| {
                        let seen = seen.clone();
                        async move {
                            let path = request.uri().path().to_owned();
                            let host = request.uri().authority().unwrap().to_string();
                            let body = read_body(request.into_body(), MAX_RESPONSE).await.unwrap();
                            let mut review: Value = serde_json::from_slice(&body).unwrap();
                            let answer = answer(&path, &review);
                            review["host"] = host.into();
                            seen.lock().unwrap().push(review);
                            let body: Body = full(serde_json::to_vec(&answer).unwrap());
                            Ok::<_, Infallible>(Response::new(body))
                        }
                    });
                    let _ = http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        (addr, reviews, own)
    }

    struct To(SocketAddr);

    impl ServiceResolver for To {
        fn resolve<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: u16,
        ) -> BoxFuture<'a, Result<Destination, ResolveError>> {
            Box::pin(std::future::ready(Ok(self.0.into())))
        }
    }

    fn nowhere() -> Arc<dyn ServiceResolver> {
        Arc::new(To(SocketAddr::from(([127, 0, 0, 1], 1))))
    }

    fn by_url(addr: SocketAddr, path: &str, bundle: &str) -> Value {
        json!({"strategy": "Webhook", "webhook": {
            "clientConfig": {"url": format!("https://{addr}{path}"), "caBundle": bundle},
            "conversionReviewVersions": ["v1", "v1beta1"],
        }})
    }

    fn objects() -> Vec<Value> {
        vec![
            json!({"apiVersion": "example.com/v1", "kind": "Gear", "metadata": {"name": "a"}}),
            json!({"apiVersion": "example.com/v1", "kind": "Gear", "metadata": {"name": "b"}}),
        ]
    }

    async fn convert(
        conversion: &Value,
        resolver: Arc<dyn ServiceResolver>,
    ) -> Result<Vec<Value>, Status> {
        WebhookConverters::new(resolver)
            .converter("gears.example.com", conversion)
            .convert(objects(), "example.com/v2")
            .await
    }

    #[tokio::test]
    async fn a_batch_is_one_review_over_verified_tls() {
        let (issuer, bundle) = authority();
        let (addr, reviews) = serve(&issuer, "hook.gears.svc").await;
        let converted = convert(&by_url(addr, "/convert", &bundle), nowhere())
            .await
            .unwrap();
        assert_eq!(converted.len(), 2);
        assert!(
            converted
                .iter()
                .all(|o| o["apiVersion"] == "example.com/v2")
        );
        assert_eq!(converted[1]["metadata"]["name"], "b");

        let reviews = reviews.lock().unwrap();
        assert_eq!(reviews.len(), 1);
        assert_eq!(reviews[0]["apiVersion"], "apiextensions.k8s.io/v1");
        assert_eq!(reviews[0]["kind"], "ConversionReview");
        assert_eq!(reviews[0]["request"]["desiredAPIVersion"], "example.com/v2");
        assert_eq!(reviews[0]["request"]["objects"], Value::Array(objects()));
        assert_eq!(reviews[0]["request"]["uid"].as_str().unwrap().len(), 36);
    }

    #[tokio::test]
    async fn a_service_is_called_at_its_endpoint_under_its_cluster_name() {
        let (issuer, bundle) = authority();
        let (addr, reviews) = serve(&issuer, "hook.gears.svc").await;
        let conversion = json!({"strategy": "Webhook", "webhook": {
            "clientConfig": {
                "service": {"namespace": "gears", "name": "hook", "path": "/convert"},
                "caBundle": bundle,
            },
            "conversionReviewVersions": ["v1"],
        }});
        let converted = convert(&conversion, Arc::new(To(addr))).await.unwrap();
        assert_eq!(converted.len(), 2);
        assert_eq!(reviews.lock().unwrap().len(), 1);
        assert_eq!(reviews.lock().unwrap()[0]["host"], "hook.gears.svc:443");

        // The certificate has to name the Service.
        let mut other = conversion.clone();
        other["webhook"]["clientConfig"]["service"]["name"] = "other".into();
        let refused = convert(&other, Arc::new(To(addr))).await.unwrap_err();
        assert_eq!(refused.code, 500);
        assert_eq!(reviews.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_bundle_may_be_the_webhooks_own_certificate() {
        let (issuer, _) = authority();
        let (addr, reviews, own) = serve_certified(&issuer, "hook.gears.svc").await;
        let (_, _, sibling) = serve_certified(&issuer, "hook.gears.svc").await;
        convert(&by_url(addr, "/convert", &own), nowhere())
            .await
            .unwrap();
        assert_eq!(reviews.lock().unwrap().len(), 1);

        let refused = convert(&by_url(addr, "/convert", &sibling), nowhere())
            .await
            .unwrap_err();
        assert!(refused.message.contains("UnknownIssuer"), "{refused:?}");
        let by_service = json!({"strategy": "Webhook", "webhook": {
            "clientConfig": {
                "service": {"namespace": "gears", "name": "other", "path": "/convert"},
                "caBundle": own,
            },
            "conversionReviewVersions": ["v1"],
        }});
        let refused = convert(&by_service, Arc::new(To(addr))).await.unwrap_err();
        assert!(refused.message.contains("NotValidForName"), "{refused:?}");
        assert_eq!(reviews.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_webhook_that_cannot_be_verified_is_not_called() {
        let (issuer, _) = authority();
        let (_, stranger) = authority();
        let (addr, reviews) = serve(&issuer, "hook.gears.svc").await;
        for bundle in [stranger.as_str(), "", "bm90IHBlbQ=="] {
            let refused = convert(&by_url(addr, "/convert", bundle), nowhere())
                .await
                .unwrap_err();
            assert_eq!(refused.code, 500, "{bundle}");
            assert!(
                refused
                    .message
                    .contains("conversion webhook for gears.example.com failed: "),
                "{}",
                refused.message
            );
        }
        assert!(reviews.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn answers_that_break_the_contract_are_refused() {
        let (issuer, bundle) = authority();
        let (addr, _) = serve(&issuer, "hook.gears.svc").await;
        for (path, problem) in [
            ("/wrong-uid", "expected response.uid="),
            (
                "/bare",
                "expected webhook response of apiextensions.k8s.io/v1, Kind=ConversionReview",
            ),
            (
                "/other-version",
                "got apiextensions.k8s.io/v1beta1, Kind=ConversionReview",
            ),
            ("/short", "expected 2 converted objects, got 1"),
            (
                "/failure",
                "the webhook reported a failure: no such version",
            ),
        ] {
            let refused = convert(&by_url(addr, path, &bundle), nowhere())
                .await
                .unwrap_err();
            assert_eq!(refused.code, 500);
            assert!(refused.message.contains(problem), "{}", refused.message);
        }
    }

    #[test]
    fn a_converted_object_may_nest_as_deep_as_any_object() {
        let answer = |levels: &[usize]| {
            let nested = |levels: usize| format!("{}{}", "[".repeat(levels), "]".repeat(levels));
            let objects: Vec<String> = levels.iter().map(|levels| nested(*levels)).collect();
            format!(
                r#"{{"apiVersion": "{REVIEW_API_VERSION}", "kind": "{REVIEW_KIND}", "response": {{
                    "uid": "u", "result": {{"status": "Success"}}, "convertedObjects": [{}]}}}}"#,
                objects.join(",")
            )
        };
        let objects = converted(answer(&[1, MAX_DEPTH]).as_bytes(), "u", 2).unwrap();
        assert_eq!(height(&objects[1], MAX_DEPTH), Some(MAX_DEPTH));
        let refused = converted(answer(&[1, MAX_DEPTH + 1]).as_bytes(), "u", 2).unwrap_err();
        assert!(refused.starts_with("invalid converted object at index 1: "));
    }

    #[tokio::test]
    async fn a_webhook_that_does_not_list_v1_is_called_with_it() {
        let (issuer, bundle) = authority();
        let (addr, reviews) = serve(&issuer, "hook.gears.svc").await;
        let listing = |path: &str| {
            let mut conversion = by_url(addr, path, &bundle);
            conversion["webhook"]["conversionReviewVersions"] = json!(["v1beta1", "v1beta2"]);
            conversion
        };
        let converted = convert(&listing("/convert"), nowhere()).await.unwrap();
        assert_eq!(converted.len(), 2);
        assert_eq!(reviews.lock().unwrap()[0]["apiVersion"], REVIEW_API_VERSION);

        let refused = convert(&listing("/other-version"), nowhere()).await;
        let message = refused.unwrap_err().message;
        assert!(
            message.contains("conversion webhook for gears.example.com failed: v1 is required"),
            "{message}"
        );
    }
}
