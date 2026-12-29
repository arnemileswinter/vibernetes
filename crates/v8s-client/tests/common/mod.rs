//! A Kubernetes API over HTTP for tests: the listener is the real one, the state is the
//! in-memory client, and the wire shapes in between are what an API server sends.

#![allow(dead_code, clippy::unwrap_used, reason = "shared test helpers")]

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use futures_core::Stream;
use http::{HeaderMap, Method, Request, Response};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::{Frame, Incoming};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use v8s_api::client::fake::FakeClient;
use v8s_api::client::{
    Client, DeleteOptions, ListOptions, Object, Patch, PatchType, Preconditions, PropagationPolicy,
    ResourceVersionMatch, WatchEvent, WatchOptions, WatchStream, WriteOptions,
};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::status::Status;
use v8s_apiserver::pki::{Pki, PkiConfig};
use v8s_apiserver::serve::{
    Body, BoxError, ConnectionInfo, Handler, Limits, full, read_body, serve,
};
use v8s_apiserver::tls::Tls;
use v8s_client::{Config, Credentials, HttpClient, Server};
use v8s_crypto::cert::TrustBundle;

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "v8s-client-it-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn pki(dir: &TempDir) -> Pki {
    let config = PkiConfig {
        dir: dir.0.join("pki"),
        key_type: v8s_crypto::alg::KeyType::DEFAULT,
        cluster_domain: "cluster.local".into(),
        service_ip: "10.43.0.1".parse().unwrap(),
        dns_names: vec![],
        ip_addresses: vec![],
    };
    Pki::load_or_create(config, SystemTime::now()).unwrap()
}

/// The authorities of a running server once more, as its signer would hold them.
pub fn pki_at(server: &TestServer) -> Pki {
    pki(&server.dir)
}

/// What the server saw of one request.
#[derive(Debug, Clone)]
pub struct Seen {
    pub method: Method,
    pub target: String,
    pub headers: HeaderMap,
    pub peer: Option<String>,
    pub remote: SocketAddr,
    pub body: Bytes,
}

impl Seen {
    pub fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .map_or("", |value| value.to_str().unwrap())
    }
}

/// A canned answer that takes the place of the API for one request.
pub enum Fault {
    Respond {
        code: u16,
        headers: Vec<(&'static str, String)>,
        body: String,
    },
    /// Never answers.
    Hang,
    /// Answers after this time.
    Late(Duration),
}

impl Fault {
    pub fn status(code: u16, headers: &[(&'static str, &str)]) -> Self {
        Self::Respond {
            code,
            headers: headers.iter().map(|(k, v)| (*k, (*v).to_owned())).collect(),
            body: json!({"kind": "Status", "apiVersion": "v1", "status": "Failure", "code": code})
                .to_string(),
        }
    }
}

#[derive(Default)]
pub struct Api {
    pub fake: Arc<FakeClient>,
    pub faults: Mutex<VecDeque<Fault>>,
    pub seen: Mutex<Vec<Seen>>,
    /// Whether `sendInitialEvents` and the metadata-only forms are understood.
    pub old_server: AtomicBool,
    /// Headers added to every answer of the API.
    pub warnings: Mutex<Vec<String>>,
    /// Users whose certificates are not taken.
    pub turned_away: Mutex<Vec<String>>,
}

impl Api {
    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    pub fn last(&self) -> Seen {
        self.seen().pop().unwrap()
    }

    pub fn fault(&self, fault: Fault) {
        self.faults.lock().unwrap().push_back(fault);
    }
}

fn decode(text: &str) -> String {
    let mut out = Vec::new();
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'%' => {
                let hex = [bytes.next().unwrap(), bytes.next().unwrap()];
                out.push(u8::from_str_radix(std::str::from_utf8(&hex).unwrap(), 16).unwrap());
            }
            b'+' => out.push(b' '),
            other => out.push(other),
        }
    }
    String::from_utf8(out).unwrap()
}

struct Query(Vec<(String, String)>);

impl Query {
    fn parse(query: Option<&str>) -> Self {
        Self(
            query
                .unwrap_or_default()
                .split('&')
                .filter(|pair| !pair.is_empty())
                .map(|pair| {
                    let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                    (decode(key), decode(value))
                })
                .collect(),
        )
    }

    fn get(&self, key: &str) -> Option<String> {
        self.0
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    }

    fn is(&self, key: &str) -> bool {
        self.get(key).is_some_and(|v| v == "true" || v == "1")
    }
}

enum Route {
    Collection(ResourceScope),
    Object(ResourceRef),
}

fn route(path: &str) -> Option<Route> {
    let segments: Vec<String> = path.split('/').skip(1).map(decode).collect();
    let (group, rest) = match segments.split_first()? {
        (root, rest) if root == "api" => (String::new(), rest),
        (root, rest) if root == "apis" => {
            let (group, rest) = rest.split_first()?;
            (group.clone(), rest)
        }
        _ => return None,
    };
    let (version, rest) = rest.split_first()?;
    let (namespace, rest) = match rest {
        [namespaces, namespace, rest @ ..] if namespaces == "namespaces" && !rest.is_empty() => {
            (Some(namespace.clone()), rest)
        }
        rest => (None, rest),
    };
    let (resource, rest) = rest.split_first()?;
    let gvr = GroupVersionResource::new(group, version.clone(), resource.clone());
    let scope = match namespace {
        Some(namespace) => ResourceScope::namespaced(gvr, namespace),
        None => ResourceScope::all(gvr),
    };
    Some(match rest.split_first() {
        None => Route::Collection(scope),
        Some((name, [])) => Route::Object(scope.object(name.clone())),
        Some((name, subresource)) => Route::Object(
            scope
                .object(name.clone())
                .subresource(subresource.join("/")),
        ),
    })
}

fn respond(code: u16, body: impl Into<Bytes>) -> Response<Body> {
    Response::builder()
        .status(code)
        .header("content-type", "application/json")
        .body(full(body))
        .unwrap()
}

fn failure(status: &Status) -> Response<Body> {
    respond(status.code, serde_json::to_vec(status).unwrap())
}

fn object_or_failure(code: u16, result: Result<Object, Status>) -> Response<Body> {
    match result {
        Ok(object) => respond(code, object.bytes),
        Err(status) => failure(&status),
    }
}

fn write_options(query: &Query) -> WriteOptions {
    WriteOptions {
        dry_run: query.get("dryRun").is_some(),
        field_manager: query.get("fieldManager"),
    }
}

fn list_options(query: &Query) -> ListOptions {
    ListOptions {
        label_selector: query.get("labelSelector"),
        field_selector: query.get("fieldSelector"),
        limit: query.get("limit").map(|l| l.parse().unwrap()),
        continue_token: query.get("continue"),
        resource_version: query.get("resourceVersion"),
        resource_version_match: query.get("resourceVersionMatch").map(|m| match &*m {
            "Exact" => ResourceVersionMatch::Exact,
            _ => ResourceVersionMatch::NotOlderThan,
        }),
    }
}

fn delete_options(body: &[u8]) -> DeleteOptions {
    let body: Value = serde_json::from_slice(body).unwrap_or_default();
    let text = |value: &Value| value.as_str().map(str::to_owned);
    DeleteOptions {
        grace_period_seconds: body["gracePeriodSeconds"].as_i64(),
        preconditions: Preconditions {
            uid: text(&body["preconditions"]["uid"]),
            resource_version: text(&body["preconditions"]["resourceVersion"]),
        },
        propagation_policy: match body["propagationPolicy"].as_str() {
            Some("Orphan") => Some(PropagationPolicy::Orphan),
            Some("Foreground") => Some(PropagationPolicy::Foreground),
            Some("Background") => Some(PropagationPolicy::Background),
            _ => None,
        },
        dry_run: body["dryRun"].is_array(),
    }
}

fn reduced(object: &Object, metadata_only: bool) -> Bytes {
    if metadata_only {
        object.metadata_only().unwrap().bytes
    } else {
        object.bytes.clone()
    }
}

fn frame(kind: &str, object: &[u8]) -> Bytes {
    let mut out = format!("{{\"type\":\"{kind}\",\"object\":").into_bytes();
    out.extend_from_slice(object);
    out.extend_from_slice(b"}\n");
    out.into()
}

fn bookmark(resource_version: &str, initial_events_end: bool) -> Bytes {
    let mut metadata = json!({"resourceVersion": resource_version});
    if initial_events_end {
        metadata["annotations"] = json!({"k8s.io/initial-events-end": "true"});
    }
    let object = json!({"kind": "ConfigMap", "apiVersion": "v1", "metadata": metadata});
    frame("BOOKMARK", object.to_string().as_bytes())
}

struct Frames {
    head: VecDeque<Bytes>,
    // A response body must be `Sync`; a watch is only `Send`.
    events: Mutex<Option<WatchStream>>,
    metadata_only: bool,
}

impl Stream for Frames {
    type Item = Result<Frame<Bytes>, BoxError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(bytes) = self.head.pop_front() {
            return Poll::Ready(Some(Ok(Frame::data(bytes))));
        }
        let metadata_only = self.metadata_only;
        let mut slot = self.events.lock().unwrap();
        let Some(events) = slot.as_mut() else {
            return Poll::Ready(None);
        };
        let bytes = match events.as_mut().poll_next(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(None) => return Poll::Ready(None),
            Poll::Ready(Some(Ok(event))) => match event {
                WatchEvent::Added(o) => frame("ADDED", &reduced(&o, metadata_only)),
                WatchEvent::Modified(o) => frame("MODIFIED", &reduced(&o, metadata_only)),
                WatchEvent::Deleted(o) => frame("DELETED", &reduced(&o, metadata_only)),
                WatchEvent::Bookmark { resource_version } => bookmark(&resource_version, false),
            },
            Poll::Ready(Some(Err(status))) => {
                *slot = None;
                frame("ERROR", &serde_json::to_vec(&status).unwrap())
            }
        };
        Poll::Ready(Some(Ok(Frame::data(bytes))))
    }
}

impl Api {
    async fn list(
        &self,
        scope: &ResourceScope,
        query: &Query,
        metadata_only: bool,
    ) -> Response<Body> {
        let list = match self.fake.list(scope, &list_options(query)).await {
            Ok(list) => list,
            Err(status) => return failure(&status),
        };
        let mut metadata = json!({"resourceVersion": list.resource_version});
        if let Some(token) = list.continue_token {
            metadata["continue"] = token.into();
        }
        if let Some(remaining) = list.remaining_item_count {
            metadata["remainingItemCount"] = remaining.into();
        }
        let kind = if metadata_only {
            "PartialObjectMetadataList"
        } else {
            "ConfigMapList"
        };
        let mut body = format!(
            "{{\"kind\":\"{kind}\",\"apiVersion\":\"v1\",\"metadata\":{metadata},\"items\":["
        )
        .into_bytes();
        for (index, item) in list.items.iter().enumerate() {
            if index > 0 {
                body.push(b',');
            }
            body.extend_from_slice(&reduced(item, metadata_only));
        }
        body.extend_from_slice(b"]}\n");
        respond(200, body)
    }

    async fn watch(
        &self,
        scope: &ResourceScope,
        query: &Query,
        metadata_only: bool,
    ) -> Response<Body> {
        let mut options = WatchOptions {
            label_selector: query.get("labelSelector"),
            field_selector: query.get("fieldSelector"),
            resource_version: query.get("resourceVersion"),
            allow_bookmarks: query.is("allowWatchBookmarks"),
        };
        let mut head = VecDeque::new();
        if query.is("sendInitialEvents") {
            if self.old_server.load(Ordering::Relaxed) {
                let mut status = Status::bad_request("sendInitialEvents is forbidden for watch");
                status.code = 422;
                status.reason = v8s_api::status::Reason::Invalid;
                return failure(&status);
            }
            let selection = ListOptions {
                label_selector: options.label_selector.clone(),
                field_selector: options.field_selector.clone(),
                ..ListOptions::default()
            };
            let list = self.fake.list(scope, &selection).await.unwrap();
            for item in &list.items {
                head.push_back(frame("ADDED", &reduced(item, metadata_only)));
            }
            head.push_back(bookmark(&list.resource_version, true));
            options.resource_version = Some(list.resource_version);
        }
        match self.fake.watch(scope, &options).await {
            Ok(events) => {
                let frames = Frames {
                    head,
                    events: Mutex::new(Some(events)),
                    metadata_only,
                };
                Response::builder()
                    .header("content-type", "application/json")
                    .body(BodyExt::boxed(StreamBody::new(frames)))
                    .unwrap()
            }
            Err(status) => failure(&status),
        }
    }

    async fn api(&self, seen: &Seen) -> Response<Body> {
        let (path, query) = match seen.target.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (seen.target.as_str(), None),
        };
        let query = Query::parse(query);
        let Some(route) = route(path) else {
            return respond(404, "404 page not found\n");
        };
        let fake = &self.fake;
        let accept = seen.header("accept");
        let metadata_only =
            accept.contains("as=PartialObjectMetadata") && !self.old_server.load(Ordering::Relaxed);
        let body = seen.body.clone();
        match (&seen.method, route) {
            (&Method::GET, Route::Collection(scope)) if query.is("watch") => {
                self.watch(&scope, &query, metadata_only).await
            }
            (&Method::GET, Route::Collection(scope)) => {
                self.list(&scope, &query, metadata_only).await
            }
            (&Method::POST, Route::Collection(scope)) => {
                object_or_failure(201, fake.create(&scope, body, &write_options(&query)).await)
            }
            (&Method::DELETE, Route::Collection(scope)) => {
                let options = delete_options(&body);
                match fake
                    .delete_collection(&scope, &list_options(&query), &options)
                    .await
                {
                    Ok(()) => respond(200, r#"{"kind":"ConfigMapList","items":[]}"#),
                    Err(status) => failure(&status),
                }
            }
            (&Method::GET, Route::Object(target)) => {
                object_or_failure(200, fake.get(&target).await)
            }
            (&Method::POST, Route::Object(target)) => {
                match fake
                    .create_subresource(&target, body, &write_options(&query))
                    .await
                {
                    Ok(bytes) => respond(201, bytes),
                    Err(status) => failure(&status),
                }
            }
            (&Method::PUT, Route::Object(target)) => object_or_failure(
                200,
                fake.update(&target, body, &write_options(&query)).await,
            ),
            (&Method::PATCH, Route::Object(target)) => {
                let patch_type = match seen.header("content-type") {
                    "application/json-patch+json" => PatchType::Json,
                    "application/merge-patch+json" => PatchType::Merge,
                    "application/strategic-merge-patch+json" => PatchType::StrategicMerge,
                    "application/apply-patch+yaml" => PatchType::Apply,
                    other => {
                        return failure(&Status::unsupported_media_type(&[other]));
                    }
                };
                let patch = Patch {
                    patch_type,
                    body,
                    force: query.is("force"),
                };
                object_or_failure(
                    200,
                    fake.patch(&target, patch, &write_options(&query)).await,
                )
            }
            (&Method::DELETE, Route::Object(target)) => {
                match fake.delete(&target, &delete_options(&body)).await {
                    Ok(Some(object)) => respond(200, object.bytes),
                    Ok(None) => respond(
                        200,
                        r#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Success"}"#,
                    ),
                    Err(status) => failure(&status),
                }
            }
            _ => respond(405, "method not allowed\n"),
        }
    }
}

impl Handler for Api {
    async fn handle(
        &self,
        request: Request<Incoming>,
        connection: Arc<ConnectionInfo>,
    ) -> Response<Body> {
        // Asked by the client itself, not by its caller.
        if request.uri().path() == "/readyz" {
            return respond(200, "ok");
        }
        let (parts, body) = request.into_parts();
        let seen = Seen {
            method: parts.method,
            target: parts
                .uri
                .path_and_query()
                .map(|target| target.as_str().to_owned())
                .unwrap_or_default(),
            headers: parts.headers,
            peer: connection
                .peer_certificate
                .as_ref()
                .and_then(|peer| peer.common_name.clone()),
            remote: connection.remote_addr,
            body: read_body(body, 4 * 1024 * 1024).await.unwrap(),
        };
        self.seen.lock().unwrap().push(seen.clone());
        let turned_away = |peer| self.turned_away.lock().unwrap().contains(peer);
        if seen.peer.as_ref().is_some_and(turned_away) {
            return failure(&Status::unauthorized("not a certificate of the node"));
        }
        let fault = self.faults.lock().unwrap().pop_front();
        match fault {
            Some(Fault::Hang) => std::future::pending().await,
            Some(Fault::Late(by)) => {
                tokio::time::sleep(by).await;
                self.api(&seen).await
            }
            Some(Fault::Respond {
                code,
                headers,
                body,
            }) => {
                let mut response = Response::builder().status(code);
                for (name, value) in headers {
                    response = response.header(name, value);
                }
                response.body(full(body)).unwrap()
            }
            None => {
                let mut response = self.api(&seen).await;
                for warning in self.warnings.lock().unwrap().iter() {
                    response
                        .headers_mut()
                        .append("warning", warning.parse().unwrap());
                }
                response
            }
        }
    }
}

pub struct TestServer {
    pub addr: SocketAddr,
    pub api: Arc<Api>,
    pub pki: Pki,
    pub tls: Arc<Tls>,
    dir: TempDir,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl TestServer {
    pub async fn start() -> Self {
        let dir = TempDir::new();
        let pki = pki(&dir);
        let serving = pki.issue_serving(SystemTime::now()).unwrap();
        let tls = Arc::new(
            Tls::new(
                &serving,
                pki.server_ca().trust(),
                pki.client_ca().trust(),
                pki.front_proxy_ca().trust(),
                &TrustBundle::new([]).unwrap(),
            )
            .unwrap(),
        );
        let mut server = Self {
            addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            api: Arc::new(Api::default()),
            pki,
            tls,
            dir,
            stop: None,
            task: None,
        };
        server.listen().await;
        server
    }

    /// Another server of the same cluster: its state and authority, a port of its own,
    /// and its own record of requests and faults.
    pub async fn replica(&self) -> Self {
        let api = Api {
            fake: self.api.fake.clone(),
            ..Api::default()
        };
        let mut server = Self {
            addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            api: Arc::new(api),
            pki: pki(&self.dir),
            tls: self.tls.clone(),
            dir: TempDir::new(),
            stop: None,
            task: None,
        };
        server.listen().await;
        server
    }

    /// Starts serving, on the previous address after a [`TestServer::stop`].
    pub async fn listen(&mut self) {
        let listener = TcpListener::bind(self.addr).await.unwrap();
        self.addr = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let limits = Limits {
            shutdown_grace: Duration::ZERO,
            ..Limits::default()
        };
        let (tls, api) = (self.tls.clone(), self.api.clone());
        self.stop = Some(stop);
        self.task = Some(tokio::spawn(async move {
            serve(listener, tls, limits, api, async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
        }));
    }

    /// Stops serving and closes every connection.
    pub async fn stop(&mut self) {
        drop(self.stop.take());
        if let Some(task) = self.task.take() {
            task.await.unwrap();
        }
    }

    pub fn url(&self) -> String {
        format!("https://localhost:{}", self.addr.port())
    }

    pub fn config(&self, credentials: Credentials) -> Config {
        Config::new(
            Server::parse(&self.url(), None).unwrap(),
            self.pki.server_ca().trust().clone(),
            credentials,
        )
    }

    pub fn client(&self, credentials: Credentials) -> HttpClient {
        HttpClient::new(self.config(credentials)).unwrap()
    }
}

/// How many connections the requests so far arrived on.
pub fn connections(server: &TestServer) -> usize {
    let remotes: std::collections::BTreeSet<_> =
        server.api.seen().iter().map(|seen| seen.remote).collect();
    remotes.len()
}
