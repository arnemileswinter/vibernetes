//! [`Client`] over one multiplexed HTTP/2 connection.
//!
//! Every request and every watch is a stream of the same connection. The connection is
//! opened on first use, replaced when it breaks, when the credentials change or when
//! another server answers sooner, and attempts to open it are paced. Failures reach the caller as the [`Status`] a server
//! would have sent: 503 when the server cannot be reached, 504 when it does not answer in
//! time.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use bytes::{Bytes, BytesMut};
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER, USER_AGENT, WARNING};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use serde::Deserialize;
use tokio::task::JoinSet;
use tokio_rustls::rustls::ClientConfig;
use v8s_api::client::{
    BoxFuture, Client, DeleteOptions, ListOptions, Object, ObjectList, Patch, PatchType, Result,
    WatchOptions, WatchStream, WriteOptions, answer_limit,
};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::meta::split_list;
use v8s_api::status::{Reason, Status};
use v8s_crypto::cert::TrustBundle;

use crate::config::{
    Config, Credentials, Error, Server, Servers, WarningHook, certificates_from_pem,
    private_key_from_pem, read, read_secret, read_token,
};
use crate::connection::{Dialed, Dials, Sender, backoff, dial_any, jitter};
use crate::request::{self, Target};
use crate::watch::Events;

/// The largest response body read into memory. Lists are paged by their consumers; a
/// response beyond this is refused instead of exhausting a small node.
const MAX_RESPONSE: usize = 64 * 1024 * 1024;
/// Attempts after the server asked to retry later (429, or 5xx with `Retry-After`).
const MAX_RETRY_AFTER: u32 = 10;
const MAX_RETRY_AFTER_WAIT: Duration = Duration::from_secs(60);
/// Attempts after a connection broke under a request that is safe to repeat.
const MAX_TRANSPORT_RETRIES: u32 = 2;
/// Answers of 503 in a row after which a server is left for the next one, and for how
/// long it is then tried last.
const UNAVAILABLE_ANSWERS: u32 = 3;
const UNAVAILABLE_PAUSE: Duration = Duration::from_secs(30);
/// How often file-based credentials are looked at again.
const CREDENTIAL_REFRESH: Duration = Duration::from_secs(60);
/// The server ends a watch after a duration drawn from this range, which spreads the
/// re-establishment of watches and bounds how long a stream outlives a credential change.
const WATCH_TIMEOUT: (Duration, Duration) = (Duration::from_secs(300), Duration::from_secs(600));

const JSON: &str = "application/json";
const METADATA_LIST: &str = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1";
const METADATA: &str = "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1";

/// What a response is asked to be.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Full,
    MetadataList,
    MetadataWatch,
}

/// The one place where the wire encoding of responses is chosen.
fn accept(form: Form) -> &'static str {
    match form {
        Form::Full => JSON,
        Form::MetadataList => METADATA_LIST,
        Form::MetadataWatch => METADATA,
    }
}

struct Call {
    method: Method,
    target: String,
    accept: &'static str,
    body: Option<(&'static str, Bytes)>,
    /// Hand over a successful response body unread.
    streaming: bool,
}

impl Call {
    fn new(method: Method, target: String) -> Self {
        Self {
            method,
            target,
            accept: JSON,
            body: None,
            streaming: false,
        }
    }

    fn body(mut self, content_type: &'static str, body: Bytes) -> Self {
        self.body = Some((content_type, body));
        self
    }
}

enum Payload {
    Whole(Bytes),
    Stream(Incoming),
}

struct Reply {
    status: StatusCode,
    payload: Payload,
}

type Stamp = [Option<SystemTime>; 2];

fn stamp(certificate: &Path, key: &Path) -> Stamp {
    [certificate, key].map(|path| std::fs::metadata(path).and_then(|m| m.modified()).ok())
}

struct Live {
    id: u64,
    sender: Sender,
    address: SocketAddr,
    bearer: Option<HeaderValue>,
    authority: Arc<str>,
    credentials: Arc<Credentials>,
    stamp: Option<Stamp>,
    refreshed: Instant,
}

#[derive(Default)]
struct State {
    live: Option<Live>,
    /// The server of the last connection, and whether that connection failed.
    server: Option<Server>,
    failed: bool,
    /// Why, for whoever reads the log.
    left_for: &'static str,
    /// A server that kept answering that it is unavailable, tried last until then.
    avoid: Option<(Server, Instant)>,
    next_id: u64,
    failures: u32,
    not_before: Option<Instant>,
}

/// Why a connection is given up.
enum Broken {
    Transport(hyper::Error),
    /// The server did not begin its answer in this time, and another one did.
    Silent(Duration),
}

/// Why there is no answer.
enum Failure {
    /// Not for want of a server: another attempt would not help.
    Status(Status),
    Broken(Broken),
}

/// A connection that is not in use yet.
struct Opened {
    sender: Sender,
    address: SocketAddr,
    bearer: Option<HeaderValue>,
    server: Server,
    credentials: Arc<Credentials>,
    stamp: Option<Stamp>,
}

#[derive(Clone)]
struct Connection {
    id: u64,
    sender: Sender,
    address: SocketAddr,
    bearer: Option<HeaderValue>,
    /// `host[:port]` of the server at the other end.
    authority: Arc<str>,
}

/// What the client shows a server and what it wants to see of one.
struct Identity {
    trust: Mutex<Arc<TrustBundle>>,
    credentials: Mutex<Arc<Credentials>>,
    /// Told of every answer of 401.
    unauthorized: tokio::sync::Notify,
}

struct Inner {
    server: Server,
    servers: Servers,
    identity: Arc<Identity>,
    /// Answers of 503 in a row on the current connection.
    unavailable: AtomicU32,
    dials: Arc<Dials>,
    request_timeout: Duration,
    user_agent: HeaderValue,
    on_warning: WarningHook,
    state: tokio::sync::Mutex<State>,
    watch_list_unsupported: AtomicBool,
}

/// The API over HTTP/2. Clones share the connection.
#[derive(Clone)]
pub struct HttpClient {
    inner: Arc<Inner>,
}

fn unavailable(error: impl std::fmt::Display) -> Status {
    Status::service_unavailable(error.to_string())
}

fn bearer(token: &crate::config::Token) -> Result<HeaderValue, Error> {
    let mut value = HeaderValue::try_from(format!("Bearer {}", token.expose()))
        .map_err(|_| Error::Kubeconfig("token is not a bearer token".to_owned()))?;
    value.set_sensitive(true);
    Ok(value)
}

fn reason_for(code: u16) -> Reason {
    match code {
        400 => Reason::BadRequest,
        401 => Reason::Unauthorized,
        403 => Reason::Forbidden,
        404 => Reason::NotFound,
        405 => Reason::MethodNotAllowed,
        406 => Reason::NotAcceptable,
        409 => Reason::Conflict,
        410 => Reason::Gone,
        413 => Reason::RequestEntityTooLarge,
        415 => Reason::UnsupportedMediaType,
        422 => Reason::Invalid,
        429 => Reason::TooManyRequests,
        500 => Reason::InternalError,
        503 => Reason::ServiceUnavailable,
        504 => Reason::Timeout,
        _ => Reason::Unknown,
    }
}

fn is_status(body: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct Kind<'a> {
        #[serde(default, borrow)]
        kind: Option<std::borrow::Cow<'a, str>>,
    }
    serde_json::from_slice::<Kind<'_>>(body).is_ok_and(|k| k.kind.as_deref() == Some("Status"))
}

/// The failure a response body describes: the `Status` it holds, or one made from the
/// HTTP code when the body is something else, as from a proxy in between.
pub(crate) fn status_from_body(code: u16, body: &[u8]) -> Status {
    if is_status(body)
        && let Ok(mut status) = serde_json::from_slice::<Status>(body)
    {
        if status.code == 0 {
            status.code = code;
        }
        return status;
    }
    let text = String::from_utf8_lossy(&body[..body.len().min(256)]);
    Status {
        code,
        reason: reason_for(code),
        message: format!(
            "the server responded with the status code {code} but did not return more information: {}",
            text.trim()
        ),
        details: None,
    }
}

/// The text of a `Warning: 299 - "text"` header value.
fn warning_text(value: &str) -> Option<String> {
    let rest = value.trim().strip_prefix("299 ")?;
    let (_agent, rest) = rest.split_once(' ')?;
    let quoted = rest.trim_start().strip_prefix('"')?;
    let mut text = String::new();
    let mut chars = quoted.chars();
    loop {
        match chars.next()? {
            '"' => return Some(text),
            '\\' => text.push(chars.next()?),
            other => text.push(other),
        }
    }
}

fn retry_after(status: StatusCode, headers: &HeaderMap) -> Option<Duration> {
    if status != StatusCode::TOO_MANY_REQUESTS && !status.is_server_error() {
        return None;
    }
    let seconds: u64 = headers
        .get(RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()?;
    Some(Duration::from_secs(seconds).min(MAX_RETRY_AFTER_WAIT))
}

/// The head of the answer.
async fn sent(
    mut sender: Sender,
    request: Request<Full<Bytes>>,
) -> hyper::Result<Response<Incoming>> {
    sender.ready().await?;
    sender.send_request(request).await
}

async fn collect(mut body: Incoming) -> Result<Bytes> {
    let mut first: Option<Bytes> = None;
    let mut rest: Option<BytesMut> = None;
    let mut length = 0usize;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| unavailable(format_args!("reading the response: {e}")))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        length += data.len();
        if length > MAX_RESPONSE {
            return Err(Status::internal_error(format!(
                "the response exceeds {MAX_RESPONSE} bytes; list with a limit"
            )));
        }
        match (&mut rest, first.take()) {
            (Some(rest), _) => rest.extend_from_slice(&data),
            (None, None) => first = Some(data),
            (None, Some(head)) => {
                let mut buffer = BytesMut::with_capacity(head.len() + data.len());
                buffer.extend_from_slice(&head);
                buffer.extend_from_slice(&data);
                rest = Some(buffer);
            }
        }
    }
    Ok(rest.map(BytesMut::freeze).or(first).unwrap_or_default())
}

fn object(bytes: Bytes) -> Result<Object> {
    Object::from_bytes(bytes).map_err(|e| {
        Status::internal_error(format_args!("the server sent a malformed object: {e}"))
    })
}

fn write_params(target: &mut Target, options: &WriteOptions) {
    if options.dry_run {
        target.param("dryRun", "All");
    }
    target.optional("fieldManager", options.field_manager.as_deref());
}

fn selection_params(target: &mut Target, options: &ListOptions) {
    target
        .optional("labelSelector", options.label_selector.as_deref())
        .optional("fieldSelector", options.field_selector.as_deref())
        .optional("limit", options.limit.map(|l| l.to_string()).as_deref())
        .optional("continue", options.continue_token.as_deref())
        .optional("resourceVersion", options.resource_version.as_deref())
        .optional(
            "resourceVersionMatch",
            options
                .resource_version_match
                .map(v8s_api::client::ResourceVersionMatch::as_str),
        );
}

fn delete_body(options: &DeleteOptions) -> Bytes {
    let mut body = serde_json::Map::new();
    body.insert("kind".to_owned(), "DeleteOptions".into());
    body.insert("apiVersion".to_owned(), "v1".into());
    if let Some(grace) = options.grace_period_seconds {
        body.insert("gracePeriodSeconds".to_owned(), grace.into());
    }
    let mut preconditions = serde_json::Map::new();
    if let Some(uid) = &options.preconditions.uid {
        preconditions.insert("uid".to_owned(), uid.as_str().into());
    }
    if let Some(revision) = &options.preconditions.resource_version {
        preconditions.insert("resourceVersion".to_owned(), revision.as_str().into());
    }
    if !preconditions.is_empty() {
        body.insert("preconditions".to_owned(), preconditions.into());
    }
    if let Some(policy) = options.propagation_policy {
        body.insert("propagationPolicy".to_owned(), policy.as_str().into());
    }
    if options.dry_run {
        body.insert("dryRun".to_owned(), vec!["All"].into());
    }
    serde_json::Value::Object(body).to_string().into()
}

/// Whether the object a delete returned is still there: marked as deleting and held by
/// finalizers or a grace period. Otherwise it is the last state of an object now gone.
fn survives_delete(object: &Object) -> bool {
    object.meta.is_deleting()
        && (!object.meta.finalizers.is_empty()
            || object
                .meta
                .deletion_grace_period_seconds
                .is_some_and(|s| s > 0))
}

impl Inner {
    fn credentials(&self) -> Arc<Credentials> {
        self.identity
            .credentials
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn trust(&self) -> Arc<TrustBundle> {
        self.identity
            .trust
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn tls(&self, credentials: &Credentials) -> Result<(Arc<ClientConfig>, Option<Stamp>), Error> {
        let trust = &*self.trust();
        let (mut config, stamp) = match credentials {
            Credentials::Certificate { chain, key } => (
                v8s_crypto::tls::client_config(trust, Some((chain.clone(), key)))?,
                None,
            ),
            Credentials::CertificateFiles { certificate, key } => {
                // Taken first: a change between here and the reads is then seen later.
                let stamp = stamp(certificate, key);
                let chain = certificates_from_pem(&read(certificate)?, certificate)?;
                let key = private_key_from_pem(&read_secret(key)?, key)?;
                (
                    v8s_crypto::tls::client_config(trust, Some((chain, &key)))?,
                    Some(stamp),
                )
            }
            Credentials::Anonymous | Credentials::Token(_) | Credentials::TokenFile(_) => {
                (v8s_crypto::tls::client_config(trust, None)?, None)
            }
        };
        config.alpn_protocols = vec![b"h2".to_vec()];
        Ok((Arc::new(config), stamp))
    }

    fn bearer(credentials: &Credentials) -> Result<Option<HeaderValue>, Error> {
        match credentials {
            Credentials::Token(token) => bearer(token).map(Some),
            Credentials::TokenFile(path) => bearer(&read_token(path)?).map(Some),
            _ => Ok(None),
        }
    }

    /// Whether the connection still stands for what the client is to present.
    fn current(live: &mut Live, credentials: &Arc<Credentials>) -> bool {
        if live.sender.is_closed() || !Arc::ptr_eq(&live.credentials, credentials) {
            return false;
        }
        if live.refreshed.elapsed() < CREDENTIAL_REFRESH {
            return true;
        }
        live.refreshed = Instant::now();
        match &**credentials {
            Credentials::CertificateFiles { certificate, key } => {
                live.stamp == Some(stamp(certificate, key))
            }
            Credentials::TokenFile(_) => {
                match Self::bearer(credentials) {
                    Ok(bearer) => live.bearer = bearer,
                    Err(error) => tracing::warn!(%error, "keeping the previous token"),
                }
                true
            }
            _ => true,
        }
    }

    /// The servers to try, in order: the one of the last connection first, or the one
    /// after it when that connection `failed`, so that a server that went away is not what
    /// every new connection waits for.
    fn candidates(&self, state: &State, failed: bool) -> Vec<Server> {
        let mut servers = self.servers.list();
        if servers.is_empty() {
            servers.push(self.server.clone());
        }
        let last = state
            .server
            .as_ref()
            .and_then(|last| servers.iter().position(|server| server == last));
        if let Some(last) = last {
            let first = (last + usize::from(failed)) % servers.len();
            servers.rotate_left(first);
        }
        if let Some((avoided, until)) = &state.avoid
            && *until > Instant::now()
            && servers.len() > 1
            && let Some(place) = servers.iter().position(|server| server == avoided)
        {
            let avoided = servers.remove(place);
            servers.push(avoided);
        }
        servers
    }

    async fn connection(&self) -> Result<Connection> {
        let credentials = self.credentials();
        let mut state = self.state.lock().await;
        if let Some(live) = &mut state.live {
            if Self::current(live, &credentials) {
                return Ok(Connection {
                    id: live.id,
                    sender: live.sender.clone(),
                    address: live.address,
                    bearer: live.bearer.clone(),
                    authority: live.authority.clone(),
                });
            }
            let closed = live.sender.is_closed();
            if closed && !state.failed {
                state.failed = true;
                state.left_for = "its connection ended";
            }
            state.live = None;
        }
        // Held across the wait and the dial: callers queue here and share the outcome.
        if let Some(not_before) = state.not_before.take() {
            tokio::time::sleep_until(not_before.into()).await;
        }
        let candidates = self.candidates(&state, state.failed);
        match self.open(candidates, credentials).await {
            Ok(opened) => Ok(self.install(&mut state, opened)),
            Err(status) => {
                state.failures = state.failures.saturating_add(1);
                state.not_before = Some(Instant::now() + backoff(state.failures));
                Err(status)
            }
        }
    }

    async fn open(&self, servers: Vec<Server>, credentials: Arc<Credentials>) -> Result<Opened> {
        let (tls, stamp) = self.tls(&credentials).map_err(unavailable)?;
        let bearer = Self::bearer(&credentials).map_err(unavailable)?;
        let (Dialed { sender, address }, server) = dial_any(servers, &tls, &self.dials)
            .await
            .map_err(unavailable)?;
        Ok(Opened {
            sender,
            address,
            bearer,
            server,
            credentials,
            stamp,
        })
    }

    /// Makes it the connection of the requests from now on.
    fn install(&self, state: &mut State, opened: Opened) -> Connection {
        let Opened {
            sender,
            address,
            bearer,
            server,
            credentials,
            stamp,
        } = opened;
        if let Some(last) = state.server.as_ref().filter(|last| **last != server) {
            let reason = if state.failed { state.left_for } else { "" };
            tracing::info!(from = %last, to = %server, reason, "now using another API server");
        }
        let authority: Arc<str> = server.authority.as_str().into();
        state.server = Some(server);
        state.failed = false;
        self.unavailable.store(0, Ordering::Relaxed);
        state.failures = 0;
        state.next_id += 1;
        let connection = Connection {
            id: state.next_id,
            sender,
            address,
            bearer,
            authority,
        };
        state.live = Some(Live {
            id: connection.id,
            sender: connection.sender.clone(),
            address,
            bearer: connection.bearer.clone(),
            authority: connection.authority.clone(),
            credentials,
            stamp,
            refreshed: Instant::now(),
        });
        connection
    }

    /// Counts the answers of 503 in a row. A server that gives nothing else is left for
    /// the next one and tried last for a while: it accepts connections, and does not serve.
    async fn observe(&self, id: u64, status: StatusCode) {
        if status == StatusCode::UNAUTHORIZED {
            self.identity.unauthorized.notify_one();
        }
        if status != StatusCode::SERVICE_UNAVAILABLE {
            self.unavailable.store(0, Ordering::Relaxed);
            return;
        }
        if self.unavailable.fetch_add(1, Ordering::Relaxed) + 1 < UNAVAILABLE_ANSWERS
            || self.servers.list().len() < 2
        {
            return;
        }
        let mut state = self.state.lock().await;
        if state.live.as_ref().is_some_and(|live| live.id == id) {
            state.live = None;
            state.failed = true;
            state.left_for = "it answered only that it is unavailable";
            let until = Instant::now() + UNAVAILABLE_PAUSE;
            state.avoid = state.server.clone().map(|server| (server, until));
            self.unavailable.store(0, Ordering::Relaxed);
        }
    }

    async fn discard(&self, id: u64, reason: &'static str) {
        let mut state = self.state.lock().await;
        if state.live.as_ref().is_some_and(|live| live.id == id) {
            state.live = None;
            state.failed = true;
            state.left_for = reason;
        }
    }

    fn request(
        &self,
        call: &Call,
        bearer: Option<HeaderValue>,
        authority: &str,
    ) -> Result<Request<Full<Bytes>>> {
        let uri = format!("https://{authority}{}", call.target);
        let mut builder = Request::builder()
            .method(call.method.clone())
            .uri(uri)
            .header(ACCEPT, call.accept)
            .header(USER_AGENT, self.user_agent.clone());
        if let Some(bearer) = bearer {
            builder = builder.header(AUTHORIZATION, bearer);
        }
        let body = match &call.body {
            Some((content_type, body)) => {
                builder = builder.header(CONTENT_TYPE, *content_type);
                body.clone()
            }
            None => Bytes::new(),
        };
        builder
            .body(Full::new(body))
            .map_err(|e| Status::bad_request(format!("request cannot be sent: {e}")))
    }

    fn warn(&self, headers: &HeaderMap) {
        for value in headers.get_all(WARNING) {
            if let Some(text) = value.to_str().ok().and_then(warning_text) {
                (self.on_warning)(&text);
            }
        }
    }

    /// Sends the request on the connection and waits for the head of its answer.
    async fn ask(
        &self,
        call: &Call,
        connection: Connection,
    ) -> Result<Response<Incoming>, Failure> {
        let request = self
            .request(call, connection.bearer, &connection.authority)
            .map_err(Failure::Status)?;
        sent(connection.sender, request)
            .await
            .map_err(|e| Failure::Broken(Broken::Transport(e)))
    }

    /// One attempt, with the id of the connection the answer came on.
    async fn attempt(
        &self,
        call: &Call,
        connection: Connection,
    ) -> Result<(Reply, HeaderMap, u64), Failure> {
        let mut id = connection.id;
        // Only for callers that asked: a request may rightly wait in a server's queue.
        let limited = answer_limit().map(|limit| (limit, connection.clone()));
        let mut asked = std::pin::pin!(self.ask(call, connection));
        let response = match limited {
            None => asked.await?,
            Some((limit, waited_at)) => match tokio::time::timeout(limit, &mut asked).await {
                Ok(answered) => answered?,
                // One that is slow and one that is gone look alike from here. The request
                // stays where it is, and whoever answers first is the server from then on.
                Err(_) => tokio::select! {
                    biased;
                    answered = &mut asked => answered?,
                    (opened, response) = self.ask_beside(call, limit, waited_at) => {
                        id = self.replace(id, opened).await;
                        // A write is where it was sent: whether it was carried out is open.
                        response.ok_or(Failure::Broken(Broken::Silent(limit)))?
                    }
                },
            },
        };
        let (parts, body) = response.into_parts();
        let payload = if call.streaming && parts.status.is_success() {
            Payload::Stream(body)
        } else {
            Payload::Whole(collect(body).await.map_err(Failure::Status)?)
        };
        let reply = Reply {
            status: parts.status,
            payload,
        };
        Ok((reply, parts.headers, id))
    }

    /// Asks one server after the other until one answers, each on a new connection: a read
    /// is asked for itself, instead of a write whether the server is ready. Only the answer
    /// to a read is handed on.
    ///
    /// A write is not given up for the server that has it. That is one at the address of
    /// `waited_at`, whatever its name, which answers there on that connection too: behind
    /// an address there may also be another machine, in the place of one that is gone.
    async fn ask_beside(
        &self,
        call: &Call,
        limit: Duration,
        waited_at: Connection,
    ) -> (Opened, Option<Response<Incoming>>) {
        let ready = Call::new(Method::GET, format!("{}/readyz", self.server.base_path));
        let reads = call.method == Method::GET;
        let asked = if reads { call } else { &ready };
        let mut there = JoinSet::new();
        if !reads && let Ok(request) = self.request(&ready, waited_at.bearer, &waited_at.authority)
        {
            there.spawn(sent(waited_at.sender, request));
        }
        let mut there_is_ready = false;
        let mut has_the_write = Vec::new();
        let mut left = Vec::new();
        let mut failures = 0;
        loop {
            if left.is_empty() {
                let state = self.state.lock().await;
                left = self.candidates(&state, true);
                left.retain(|server| !has_the_write.contains(server));
            }
            if left.is_empty() {
                return std::future::pending().await;
            }
            if let Ok(opened) = self.open(left.clone(), self.credentials()).await {
                left.retain(|server| *server != opened.server);
                let connection = Connection {
                    id: 0,
                    sender: opened.sender.clone(),
                    address: opened.address,
                    bearer: opened.bearer.clone(),
                    authority: opened.server.authority.as_str().into(),
                };
                let answer = tokio::time::timeout(limit, self.ask(asked, connection)).await;
                if let Some(Ok(Ok(answer))) = there.try_join_next() {
                    there_is_ready = !answer.status().is_server_error();
                }
                if there_is_ready && opened.address == waited_at.address {
                    has_the_write.push(opened.server);
                } else if let Ok(Ok(response)) = answer
                    && !response.status().is_server_error()
                {
                    return (opened, reads.then_some(response));
                }
            } else {
                left.clear();
            }
            if left.is_empty() {
                failures += 1;
                tokio::time::sleep(backoff(failures)).await;
            }
        }
    }

    /// Puts the connection in the place of the one with that id, unless another has taken
    /// it already.
    async fn replace(&self, id: u64, opened: Opened) -> u64 {
        let mut state = self.state.lock().await;
        if state.live.as_ref().is_some_and(|live| live.id != id) {
            return id;
        }
        state.failed = true;
        state.left_for = "it did not answer in time";
        self.install(&mut state, opened).id
    }

    async fn send(&self, call: &Call) -> Result<Reply> {
        let started = Instant::now();
        let sent = self.send_until_answered(call).await;
        crate::metrics::requested(
            call.method.as_str(),
            &self.server.authority,
            sent.as_ref().ok().map(|reply| reply.status.as_u16()),
            (!call.streaming).then(|| started.elapsed()),
        );
        sent
    }

    async fn send_until_answered(&self, call: &Call) -> Result<Reply> {
        let mut transport_retries = 0;
        let mut retries_after = 0;
        loop {
            let connection = self.connection().await?;
            let authority = connection.authority.clone();
            let id = connection.id;
            let attempt =
                tokio::time::timeout(self.request_timeout, self.attempt(call, connection));
            let (reply, headers, id) = match attempt.await {
                Ok(Ok(answer)) => answer,
                Ok(Err(Failure::Status(status))) => return Err(status),
                Ok(Err(Failure::Broken(broken))) => {
                    if matches!(broken, Broken::Transport(_)) {
                        self.discard(id, "its connection broke").await;
                    }
                    // A cancelled request never left; anything else may have been acted on.
                    let repeatable = call.method == Method::GET
                        || matches!(&broken, Broken::Transport(error) if error.is_canceled());
                    if repeatable && transport_retries < MAX_TRANSPORT_RETRIES {
                        transport_retries += 1;
                        continue;
                    }
                    return Err(match broken {
                        Broken::Transport(error) => {
                            unavailable(format_args!("{} {authority}: {error}", call.method))
                        }
                        Broken::Silent(deadline) => Status::timeout(
                            &format!("no answer from {authority} within {deadline:?}"),
                            0,
                        ),
                    });
                }
                Err(_) => {
                    // The next one does not wait for it again before it looks elsewhere.
                    if answer_limit().is_some() {
                        self.discard(id, "it did not answer in time").await;
                    }
                    return Err(Status::timeout(
                        &format!(
                            "no response from {authority} within {:?}",
                            self.request_timeout
                        ),
                        0,
                    ));
                }
            };
            self.warn(&headers);
            self.observe(id, reply.status).await;
            if let Some(wait) = retry_after(reply.status, &headers)
                && retries_after < MAX_RETRY_AFTER
            {
                retries_after += 1;
                tokio::time::sleep(wait).await;
                continue;
            }
            return Ok(reply);
        }
    }

    /// The body of a successful response; the `Status` of a failed one.
    async fn exchange(&self, call: &Call) -> Result<(StatusCode, Bytes)> {
        let reply = self.send(call).await?;
        let Payload::Whole(body) = reply.payload else {
            return Err(Status::internal_error("unexpected streaming response"));
        };
        if reply.status.is_success() {
            Ok((reply.status, body))
        } else {
            Err(status_from_body(reply.status.as_u16(), &body))
        }
    }

    async fn list(
        &self,
        scope: &ResourceScope,
        options: &ListOptions,
        form: Form,
    ) -> Result<ObjectList> {
        let mut target = Target::new(request::collection(&self.server.base_path, scope));
        selection_params(&mut target, options);
        let mut call = Call::new(Method::GET, target.finish());
        call.accept = accept(form);
        let (_, body) = self.exchange(&call).await?;
        let list = split_list(&body).map_err(|e| {
            Status::internal_error(format_args!("the server sent a malformed list: {e}"))
        })?;
        // A server that does not know the metadata form answers with full objects.
        let reduce = form == Form::MetadataList && list.kind != "PartialObjectMetadataList";
        let items = list
            .items
            .into_iter()
            .map(|bytes| {
                let item = object(bytes)?;
                if reduce {
                    item.metadata_only().map_err(Status::internal_error)
                } else {
                    Ok(item)
                }
            })
            .collect::<Result<_>>()?;
        Ok(ObjectList {
            resource_version: list.resource_version,
            continue_token: list.continue_token,
            remaining_item_count: list.remaining_item_count,
            items,
        })
    }

    async fn open_watch(
        &self,
        scope: &ResourceScope,
        options: &WatchOptions,
        form: Form,
        initial_events: bool,
    ) -> Result<Incoming> {
        let mut target = Target::new(request::collection(&self.server.base_path, scope));
        let timeout = jitter(WATCH_TIMEOUT.0, WATCH_TIMEOUT.1).as_secs();
        target
            .param("watch", "true")
            .optional("labelSelector", options.label_selector.as_deref())
            .optional("fieldSelector", options.field_selector.as_deref())
            .optional("resourceVersion", options.resource_version.as_deref())
            .param("timeoutSeconds", &timeout.to_string());
        if options.allow_bookmarks {
            target.param("allowWatchBookmarks", "true");
        }
        if initial_events {
            target
                .param("sendInitialEvents", "true")
                .param("resourceVersionMatch", "NotOlderThan");
        }
        let mut call = Call::new(Method::GET, target.finish());
        call.accept = accept(form);
        call.streaming = true;
        let reply = self.send(&call).await?;
        match reply.payload {
            Payload::Stream(body) => Ok(body),
            Payload::Whole(body) => Err(status_from_body(reply.status.as_u16(), &body)),
        }
    }

    async fn watch(
        &self,
        scope: &ResourceScope,
        options: &WatchOptions,
        form: Form,
    ) -> Result<WatchStream> {
        // Without a revision to start from, ask for the current state as a stream that
        // ends in a bookmark; a server that cannot do that is asked the plain way.
        let from_nothing = options
            .resource_version
            .as_deref()
            .is_none_or(str::is_empty);
        let initial_events = from_nothing
            && options.allow_bookmarks
            && !self.watch_list_unsupported.load(Ordering::Relaxed);
        let body = match self.open_watch(scope, options, form, initial_events).await {
            Err(status) if initial_events && (status.is_invalid() || status.is_bad_request()) => {
                self.watch_list_unsupported.store(true, Ordering::Relaxed);
                self.open_watch(scope, options, form, false).await?
            }
            other => other?,
        };
        Ok(Box::pin(Events::new(body, form == Form::MetadataWatch)))
    }
}

impl HttpClient {
    /// Opens nothing yet; the first request connects.
    ///
    /// # Errors
    /// When the user agent cannot be sent in a header.
    pub fn new(config: Config) -> Result<Self, Error> {
        let user_agent = HeaderValue::try_from(config.user_agent)
            .map_err(|_| Error::Kubeconfig("user agent is not a header value".to_owned()))?;
        let on_warning = config
            .on_warning
            .unwrap_or_else(|| Arc::new(|text| tracing::warn!(warning = text, "API server")));
        Ok(Self {
            inner: Arc::new(Inner {
                servers: config.servers.unwrap_or_default(),
                unavailable: AtomicU32::new(0),
                dials: Arc::default(),
                server: config.server,
                identity: Arc::new(Identity {
                    trust: Mutex::new(Arc::new(config.trust)),
                    credentials: Mutex::new(Arc::new(config.credentials)),
                    unauthorized: tokio::sync::Notify::new(),
                }),
                request_timeout: config.request_timeout,
                user_agent,
                on_warning,
                state: tokio::sync::Mutex::new(State::default()),
                watch_list_unsupported: AtomicBool::new(false),
            }),
        })
    }

    /// A client of the same servers with the same identity, whatever that is replaced with
    /// later, on a connection of its own: for a runtime that must not wait for the one this
    /// client is used in.
    #[must_use]
    pub fn on_another_connection(&self) -> Self {
        let inner = &*self.inner;
        let has_no_watch_list = inner.watch_list_unsupported.load(Ordering::Relaxed);
        Self {
            inner: Arc::new(Inner {
                server: inner.server.clone(),
                servers: inner.servers.clone(),
                identity: inner.identity.clone(),
                unavailable: AtomicU32::new(0),
                dials: Arc::default(),
                request_timeout: inner.request_timeout,
                user_agent: inner.user_agent.clone(),
                on_warning: inner.on_warning.clone(),
                state: tokio::sync::Mutex::new(State::default()),
                watch_list_unsupported: AtomicBool::new(has_no_watch_list),
            }),
        }
    }

    /// Replaces the identity. Requests from now on use a new connection; watches on the
    /// old one last until the server ends them.
    pub fn set_credentials(&self, credentials: Credentials) {
        *self
            .inner
            .identity
            .credentials
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(credentials);
    }

    /// Resolves once a server did not take the credentials, those of now or of before.
    pub(crate) async fn unauthorized(&self) {
        self.inner.identity.unauthorized.notified().await;
    }

    #[must_use]
    pub fn server(&self) -> &Server {
        &self.inner.server
    }

    /// The authorities a server is verified with.
    #[must_use]
    pub fn trust(&self) -> Arc<TrustBundle> {
        self.inner.trust()
    }

    /// Replaces the authorities a server is verified with, for connections made from
    /// now on.
    pub fn set_trust(&self, trust: TrustBundle) {
        *self
            .inner
            .identity
            .trust
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(trust);
    }
}

impl Client for HttpClient {
    fn get<'a>(&'a self, target: &'a ResourceRef) -> BoxFuture<'a, Result<Object>> {
        Box::pin(async move {
            let path = request::object(&self.inner.server.base_path, target);
            let (_, body) = self.inner.exchange(&Call::new(Method::GET, path)).await?;
            object(body)
        })
    }

    fn list<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a ListOptions,
    ) -> BoxFuture<'a, Result<ObjectList>> {
        Box::pin(self.inner.list(scope, options, Form::Full))
    }

    fn watch<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a WatchOptions,
    ) -> BoxFuture<'a, Result<WatchStream>> {
        Box::pin(self.inner.watch(scope, options, Form::Full))
    }

    fn list_metadata<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a ListOptions,
    ) -> BoxFuture<'a, Result<ObjectList>> {
        Box::pin(self.inner.list(scope, options, Form::MetadataList))
    }

    fn watch_metadata<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a WatchOptions,
    ) -> BoxFuture<'a, Result<WatchStream>> {
        Box::pin(self.inner.watch(scope, options, Form::MetadataWatch))
    }

    fn create<'a>(
        &'a self,
        scope: &'a ResourceScope,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        Box::pin(async move {
            let mut target = Target::new(request::collection(&self.inner.server.base_path, scope));
            write_params(&mut target, options);
            let call = Call::new(Method::POST, target.finish()).body(JSON, body);
            let (_, body) = self.inner.exchange(&call).await?;
            object(body)
        })
    }

    fn create_subresource<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Bytes>> {
        Box::pin(async move {
            let mut path = Target::new(request::object(&self.inner.server.base_path, target));
            write_params(&mut path, options);
            let call = Call::new(Method::POST, path.finish()).body(JSON, body);
            let (_, body) = self.inner.exchange(&call).await?;
            Ok(body)
        })
    }

    fn update<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        Box::pin(async move {
            let mut path = Target::new(request::object(&self.inner.server.base_path, target));
            write_params(&mut path, options);
            let call = Call::new(Method::PUT, path.finish()).body(JSON, body);
            let (_, body) = self.inner.exchange(&call).await?;
            object(body)
        })
    }

    fn patch<'a>(
        &'a self,
        target: &'a ResourceRef,
        patch: Patch,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        Box::pin(async move {
            let mut path = Target::new(request::object(&self.inner.server.base_path, target));
            write_params(&mut path, options);
            if patch.force && patch.patch_type == PatchType::Apply {
                path.param("force", "true");
            }
            let call = Call::new(Method::PATCH, path.finish())
                .body(patch.patch_type.content_type(), patch.body);
            let (_, body) = self.inner.exchange(&call).await?;
            object(body)
        })
    }

    fn delete<'a>(
        &'a self,
        target: &'a ResourceRef,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<Option<Object>>> {
        Box::pin(async move {
            let path = request::object(&self.inner.server.base_path, target);
            let call = Call::new(Method::DELETE, path).body(JSON, delete_body(options));
            let (code, body) = self.inner.exchange(&call).await?;
            if is_status(&body) {
                return Ok(None);
            }
            let object = object(body)?;
            Ok((code == StatusCode::ACCEPTED || survives_delete(&object)).then_some(object))
        })
    }

    fn delete_collection<'a>(
        &'a self,
        scope: &'a ResourceScope,
        selection: &'a ListOptions,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut target = Target::new(request::collection(&self.inner.server.base_path, scope));
            selection_params(&mut target, selection);
            let call = Call::new(Method::DELETE, target.finish()).body(JSON, delete_body(options));
            self.inner.exchange(&call).await?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warning_headers() {
        assert_eq!(
            warning_text(r#"299 - "batch/v1beta1 CronJob is deprecated""#).as_deref(),
            Some("batch/v1beta1 CronJob is deprecated")
        );
        assert_eq!(
            warning_text(r#"299 kube "a \"quoted\" \\ word" "Sat, 01 Jan 2028 00:00:00 GMT""#)
                .as_deref(),
            Some(r#"a "quoted" \ word"#)
        );
        for other in ["199 - \"x\"", "299 -", "299 - unquoted", "299 - \"open"] {
            assert_eq!(warning_text(other), None, "{other}");
        }
    }

    #[test]
    fn failures_without_a_status_body_are_classified_by_code() {
        let status = status_from_body(404, b"404 page not found\n");
        assert!(status.is_not_found());
        assert!(status.message.contains("404 page not found"));
        assert_eq!(status_from_body(502, b"<html>").reason, Reason::Unknown);
        // Any JSON object would decode as an empty Status.
        assert!(status_from_body(409, br#"{"kind":"Pod"}"#).is_conflict());

        let status = status_from_body(
            409,
            br#"{"kind":"Status","apiVersion":"v1","status":"Failure","message":"m","reason":"AlreadyExists","code":409}"#,
        );
        assert!(status.is_already_exists());
        assert_eq!(status.message, "m");
        let status = status_from_body(403, br#"{"kind":"Status","reason":"Forbidden"}"#);
        assert_eq!(status.code, 403);
    }

    #[test]
    fn retry_after_applies_to_throttling_and_server_errors() {
        let mut headers = HeaderMap::new();
        assert_eq!(retry_after(StatusCode::TOO_MANY_REQUESTS, &headers), None);
        headers.insert(RETRY_AFTER, HeaderValue::from_static("3"));
        let three = Some(Duration::from_secs(3));
        assert_eq!(retry_after(StatusCode::TOO_MANY_REQUESTS, &headers), three);
        assert_eq!(
            retry_after(StatusCode::SERVICE_UNAVAILABLE, &headers),
            three
        );
        assert_eq!(retry_after(StatusCode::CONFLICT, &headers), None);
        headers.insert(RETRY_AFTER, HeaderValue::from_static("86400"));
        assert_eq!(
            retry_after(StatusCode::TOO_MANY_REQUESTS, &headers),
            Some(MAX_RETRY_AFTER_WAIT)
        );
    }

    #[test]
    fn delete_options_on_the_wire() {
        assert_eq!(
            delete_body(&DeleteOptions::default()),
            r#"{"apiVersion":"v1","kind":"DeleteOptions"}"#
        );
        let options = DeleteOptions {
            grace_period_seconds: Some(0),
            preconditions: v8s_api::client::Preconditions {
                uid: Some("u".to_owned()),
                resource_version: Some("7".to_owned()),
            },
            propagation_policy: Some(v8s_api::client::PropagationPolicy::Foreground),
            dry_run: true,
        };
        let body: serde_json::Value = serde_json::from_slice(&delete_body(&options)).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "kind": "DeleteOptions", "apiVersion": "v1", "gracePeriodSeconds": 0,
                "preconditions": {"uid": "u", "resourceVersion": "7"},
                "propagationPolicy": "Foreground", "dryRun": ["All"],
            })
        );
    }

    #[test]
    fn a_deleted_object_survives_only_while_something_holds_it() {
        let state = |json: &'static str| object(Bytes::from_static(json.as_bytes())).unwrap();
        assert!(!survives_delete(&state(r#"{"metadata":{"name":"a"}}"#)));
        assert!(!survives_delete(&state(
            r#"{"metadata":{"name":"a","deletionTimestamp":"2026-01-01T00:00:00Z","deletionGracePeriodSeconds":0}}"#
        )));
        assert!(survives_delete(&state(
            r#"{"metadata":{"name":"a","deletionTimestamp":"2026-01-01T00:00:00Z","deletionGracePeriodSeconds":30}}"#
        )));
        assert!(survives_delete(&state(
            r#"{"metadata":{"name":"a","deletionTimestamp":"2026-01-01T00:00:00Z","finalizers":["x"]}}"#
        )));
    }
}
