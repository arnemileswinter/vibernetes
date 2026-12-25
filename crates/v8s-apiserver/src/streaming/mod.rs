//! Requests the server answers by connecting into the cluster: pod logs, exec, attach
//! and port forwarding through the kubelet of the pod's node, and the proxy to pods,
//! Services and nodes.
//!
//! The server translates no session: a kubelet speaks every streaming protocol a client
//! may ask for, so an upgraded connection is passed through byte for byte. Only a log
//! asked for over WebSocket is framed here, since a kubelet serves logs as a plain body.

mod location;
mod proxy;
mod rewrite;
mod scrape;
mod splice;
#[cfg(test)]
mod tests;
mod websocket;

use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use http::header::CONTENT_TYPE;
use http::request::Parts;
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use rustls::ClientConfig;
use serde_json::{Value, json};
use v8s_api::client::BoxFuture;
use v8s_api::ident::{GroupKind, GroupResource, GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::status::field::{Error as FieldError, ErrorList, Path};
use v8s_api::status::{Reason, Status};
use v8s_api::time::Time;
use v8s_crypto::cert::TrustBundle;
use v8s_crypto::tls::{
    ClientCertificate, TlsError, insecure_client_config_without_server_verification,
    renewable_client_config,
};

use self::location::{Backend, Objects};
use self::proxy::{Forward, Transport};
use crate::audit::Audited;
use crate::authn::UserInfo;
use crate::authz::{Attributes, Authorizer, forbidden_message};
use crate::egress::Dialer;
use crate::pki::Identity;
use crate::query;
use crate::registry::node_identity::{Withdrawal, withdrawn};
use crate::registry::{ListOptions, Registry};
use crate::request_info::RequestInfo;
use crate::serve::{Body, BoxError, ConnectionInfo, empty};
use crate::settle::settled;

/// Runs what goes on after its request was answered, a spliced or framed connection, as
/// a task whose panic ends only it and is counted and reported with the request's path.
/// What the session holds, its place among the server's connections and its connection
/// to the backend, is let go however it ends.
fn spawn_session(
    path: &str,
    withdrawals: [Option<Withdrawal>; 2],
    session: impl Future<Output = ()> + Send + 'static,
) {
    let path = path.to_owned();
    let session = async move {
        let [client, backend] = &withdrawals;
        tokio::select! {
            () = session => {}
            () = withdrawn(client.as_ref()) => {}
            () = withdrawn(backend.as_ref()) => {}
        }
    };
    tokio::spawn(async move {
        if let Err(error) = tokio::spawn(session).await
            && error.is_panic()
        {
            crate::metrics::panicked("session");
            tracing::error!(%path, %error, "a streaming session panicked");
        }
    });
}

/// Time a kubelet has to start answering a log request.
const LOG_TIMEOUT: Duration = Duration::from_secs(30);
/// Time a kubelet has to answer a request for a session.
const SESSION_TIMEOUT: Duration = Duration::from_secs(30);
/// Time a proxied backend has to start answering.
const PROXY_TIMEOUT: Duration = Duration::from_secs(300);
/// How much of a kubelet's refusal is passed on.
const MAX_REFUSAL: usize = 2048;
const SERVICE_LABEL: &str = "kubernetes.io/service-name";

/// The TLS configuration for connections to kubelets: their serving certificates
/// must chain to `trust` and name the address that was dialed; `identity` is what the
/// server shows them.
///
/// # Errors
/// When the identity cannot be used.
pub fn kubelet_client(trust: &TrustBundle, identity: &Identity) -> Result<ClientConfig, TlsError> {
    renewable_kubelet_client(trust, identity).map(|(config, _)| config)
}

/// As [`kubelet_client`], with the handle that replaces the identity for all handshakes
/// from then on.
///
/// # Errors
/// When the identity cannot be used.
pub fn renewable_kubelet_client(
    trust: &TrustBundle,
    identity: &Identity,
) -> Result<(ClientConfig, KubeletIdentity), TlsError> {
    let chain = vec![identity.certificate.clone()];
    let certificate = ClientCertificate::new(chain, &identity.private_key)?;
    let mut config = renewable_client_config(trust, certificate.clone())?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((config, KubeletIdentity(certificate)))
}

/// The identity the server shows kubelets, replaceable while it serves.
#[derive(Clone)]
pub struct KubeletIdentity(Arc<ClientCertificate>);

impl KubeletIdentity {
    /// # Errors
    /// When the identity cannot be used; the previous one stays.
    pub fn rotate(&self, identity: &Identity) -> Result<(), TlsError> {
        let chain = vec![identity.certificate.clone()];
        self.0.replace(chain, &identity.private_key)
    }
}

impl Objects for Registry {
    fn get(
        &self,
        resource: &'static str,
        namespace: Option<&str>,
        name: &str,
    ) -> Result<Value, Status> {
        let bytes = Registry::get(
            self,
            &ResourceRef {
                gvr: GroupVersionResource::from_static("", "v1", resource),
                namespace: namespace.map(Into::into),
                name: name.into(),
                subresource: None,
            },
        )?;
        serde_json::from_slice(&bytes).map_err(Status::internal_error)
    }

    fn endpoint_slices(&self, namespace: &str, service: &str) -> Result<Vec<Value>, Status> {
        let scope = ResourceScope {
            gvr: GroupVersionResource::from_static("discovery.k8s.io", "v1", "endpointslices"),
            namespace: Some(namespace.into()),
        };
        let options = ListOptions {
            label_selector: Some(format!("{SERVICE_LABEL}={service}")),
            ..ListOptions::default()
        };
        self.list(&scope, &options)?
            .items
            .iter()
            .map(|item| serde_json::from_slice(item).map_err(Status::internal_error))
            .collect()
    }

    fn admit_connect<'a>(
        &'a self,
        user: &'a UserInfo,
        info: &'a RequestInfo,
        kind: &'a str,
        options: Value,
    ) -> BoxFuture<'a, Result<Value, Status>> {
        Box::pin(async move {
            let target = ResourceRef {
                gvr: GroupVersionResource::new(
                    info.api_group.as_str(),
                    info.api_version.as_str(),
                    info.resource.as_str(),
                ),
                namespace: Some(info.namespace.as_str())
                    .filter(|namespace| !namespace.is_empty())
                    .map(Into::into),
                name: info.name.as_str().into(),
                subresource: Some(info.subresource.as_str().into()),
            };
            Registry::admit_connect(self, user, &target, kind, options).await
        })
    }
}

/// Who asks, and for what.
#[derive(Clone, Copy)]
struct Caller<'a> {
    info: &'a RequestInfo,
    user: &'a UserInfo,
    authorizer: &'a dyn Authorizer,
    remote: IpAddr,
}

/// The options object admission sees for a connect request, and its kind.
fn connect_options(info: &RequestInfo, query: &str) -> (&'static str, Value) {
    let kind = match (info.resource.as_str(), info.subresource.as_str()) {
        ("pods", "exec") => "PodExecOptions",
        ("pods", "attach") => "PodAttachOptions",
        ("pods", "portforward") => "PodPortForwardOptions",
        ("pods", _) => "PodProxyOptions",
        ("services", _) => "ServiceProxyOptions",
        _ => "NodeProxyOptions",
    };
    let mut options = json!({"apiVersion": "v1", "kind": kind});
    if matches!(kind, "PodExecOptions" | "PodAttachOptions") {
        if let Some(container) = query::values(query, "container").next() {
            options["container"] = container.into();
        }
        for stream in ["stdin", "stdout", "stderr", "tty"] {
            if query::values(query, stream).any(|value| value == "true" || value == "1") {
                options[stream] = true.into();
            }
        }
    }
    if kind == "PodExecOptions" {
        options["command"] = query::values(query, "command").collect();
    }
    (kind, options)
}

/// The client's query with the session options of `options` in place of its own.
fn admitted_query(query: &str, options: &Value) -> String {
    const SETTLED: [&str; 6] = ["container", "stdin", "stdout", "stderr", "tty", "command"];
    let mut admitted = String::new();
    for (key, value) in query::pairs(query) {
        if !SETTLED.contains(&&*key) {
            add(&mut admitted, &key, &value);
        }
    }
    if let Some(container) = options.get("container").and_then(Value::as_str) {
        add(&mut admitted, "container", container);
    }
    for stream in ["stdin", "stdout", "stderr", "tty"] {
        if options.get(stream).and_then(Value::as_bool) == Some(true) {
            add(&mut admitted, stream, "true");
        }
    }
    let command = options.get("command").and_then(Value::as_array);
    for argument in command.into_iter().flatten().filter_map(Value::as_str) {
        add(&mut admitted, "command", argument);
    }
    admitted
}

pub struct Streaming {
    objects: Box<dyn Objects>,
    transport: Transport,
    /// Spreads Service proxy requests over the endpoints.
    rotation: AtomicUsize,
}

/// The options of a log request, as far as the server looks at them.
#[derive(Debug, Default, PartialEq, Eq)]
struct LogOptions {
    container: String,
    /// The query for the kubelet.
    query: String,
}

fn flag(query: &str, key: &str) -> bool {
    query::values(query, key)
        .next()
        .is_some_and(|value| !matches!(&*value.to_ascii_lowercase(), "false" | "0"))
}

fn integer(query: &str, key: &str) -> Result<Option<i64>, Status> {
    match query::values(query, key).next() {
        None => Ok(None),
        Some(value) => value.parse().map(Some).map_err(|_| {
            Status::bad_request(format!(
                "strconv.ParseInt: parsing {value:?}: invalid syntax"
            ))
        }),
    }
}

/// Appends `key=value` to a query, escaped as a form value.
fn add(query: &mut String, key: &str, value: &str) {
    if !query.is_empty() {
        query.push('&');
    }
    query.push_str(key);
    query.push('=');
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                query.push(char::from(byte));
            }
            b' ' => query.push('+'),
            byte => query.push_str(&format!("%{byte:02X}")),
        }
    }
}

fn log_options(query: &str, pod: &str) -> Result<LogOptions, Status> {
    let tail_lines = integer(query, "tailLines")?;
    let limit_bytes = integer(query, "limitBytes")?;
    let since_seconds = integer(query, "sinceSeconds")?;
    let since_time = match query::values(query, "sinceTime").next() {
        None => None,
        Some(text) => Some(
            text.parse::<Time>()
                .map_err(|error| Status::bad_request(format!("parsing time {text:?}: {error}")))?,
        ),
    };

    let mut errors = ErrorList::default();
    if let Some(lines) = tail_lines.filter(|lines| *lines < 0) {
        let detail = "must be greater than or equal to 0";
        errors.push(FieldError::invalid(&Path::new("tailLines"), lines, detail));
    }
    if let Some(bytes) = limit_bytes.filter(|bytes| *bytes < 1) {
        let detail = "must be greater than 0";
        errors.push(FieldError::invalid(&Path::new("limitBytes"), bytes, detail));
    }
    match (since_seconds, since_time) {
        (Some(_), Some(_)) => errors.push(FieldError::forbidden(
            &Path::new(""),
            "at most one of `sinceTime` or `sinceSeconds` may be specified",
        )),
        (Some(seconds), None) if seconds < 1 => {
            let detail = "must be greater than 0";
            errors.push(FieldError::invalid(
                &Path::new("sinceSeconds"),
                seconds,
                detail,
            ));
        }
        _ => {}
    }
    // Reading one of the two streams alone is not served.
    if query::values(query, "stream").next().is_some() {
        errors.push(FieldError::forbidden(
            &Path::new("stream"),
            "may not be specified",
        ));
    }
    if !errors.is_empty() {
        return Err(Status::invalid(
            &GroupKind::new("", "PodLogOptions"),
            pod,
            &errors,
        ));
    }

    let mut kubelet = String::new();
    for key in ["follow", "previous", "timestamps"] {
        if flag(query, key) {
            add(&mut kubelet, key, "true");
        }
    }
    if let Some(seconds) = since_seconds {
        add(&mut kubelet, "sinceSeconds", &seconds.to_string());
    }
    if let Some(time) = since_time {
        add(&mut kubelet, "sinceTime", &time.to_string());
    }
    if let Some(lines) = tail_lines {
        add(&mut kubelet, "tailLines", &lines.to_string());
    }
    if let Some(bytes) = limit_bytes {
        add(&mut kubelet, "limitBytes", &bytes.to_string());
    }
    Ok(LogOptions {
        container: query::values(query, "container")
            .next()
            .unwrap_or_default()
            .into_owned(),
        query: kubelet,
    })
}

/// The kubelet's query for an exec or attach request.
fn stream_query(query: &str, with_command: bool) -> String {
    let mut kubelet = String::new();
    let streams = [
        ("stdin", "input"),
        ("stdout", "output"),
        ("stderr", "error"),
        ("tty", "tty"),
    ];
    for (option, parameter) in streams {
        if flag(query, option) {
            add(&mut kubelet, parameter, "1");
        }
    }
    if with_command {
        for argument in query::values(query, "command") {
            add(&mut kubelet, "command", &argument);
        }
    }
    kubelet
}

/// The kubelet's query for a port forward request.
fn port_query(query: &str) -> Result<String, Status> {
    let mut ports = Vec::new();
    for port in query::values(query, "ports") {
        let port: i32 = port.parse().map_err(|_| {
            Status::bad_request(format!(
                "strconv.ParseInt: parsing {port:?}: invalid syntax"
            ))
        })?;
        ports.push(port.to_string());
    }
    let mut kubelet = String::new();
    if !ports.is_empty() {
        add(&mut kubelet, "port", &ports.join(","));
    }
    Ok(kubelet)
}

/// Splits the path of a proxy request after its first `segments` segments: what
/// addresses the proxy, and what is the backend's. The backend's part comes back
/// without `.` and `..` segments, however they are spelled, so that it cannot leave
/// the root it is appended to.
fn proxy_path(path: &str, segments: usize) -> (&str, String) {
    let end = path
        .match_indices('/')
        .nth(segments)
        .map_or(path.len(), |(at, _)| at);
    let (prefix, rest) = path.split_at(end);
    let mut kept: Vec<&str> = Vec::new();
    for segment in rest.split('/') {
        let plain = segment.to_ascii_lowercase().replace("%2e", ".");
        match plain.as_str() {
            "" | "." => {}
            ".." => {
                kept.pop();
            }
            _ => kept.push(segment),
        }
    }
    let mut backend = String::with_capacity(rest.len());
    for segment in &kept {
        backend.push('/');
        backend.push_str(segment);
    }
    if rest.ends_with('/') && (kept.is_empty() || rest.len() > 1) {
        backend.push('/');
    }
    (prefix, backend)
}

fn method_not_supported(info: &RequestInfo) -> Status {
    let resource = format!("{}/{}", info.resource, info.subresource);
    Status::method_not_supported(&GroupResource::new("", resource.as_str()), &info.verb)
}

impl Streaming {
    /// `kubelet` is the configuration from [`kubelet_client`].
    ///
    /// # Errors
    /// When the TLS policy cannot be applied.
    pub fn new(
        registry: Registry,
        kubelet: ClientConfig,
        dialer: Arc<dyn Dialer>,
    ) -> Result<Self, TlsError> {
        let mut unauthenticated = insecure_client_config_without_server_verification(None)?;
        unauthenticated.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            objects: Box::new(registry.clone()),
            transport: Transport {
                dialer,
                nodes: Box::new(registry),
                kubelet: Arc::new(kubelet),
                unauthenticated: Arc::new(unauthenticated),
            },
            rotation: AtomicUsize::new(0),
        })
    }

    /// Whether `info` is a request [`Streaming::connect`] answers.
    #[must_use]
    pub fn serves(info: &RequestInfo) -> bool {
        info.is_resource_request
            && info.api_group.is_empty()
            && info.api_version == "v1"
            && !info.name.is_empty()
            && match info.resource.as_str() {
                "pods" => matches!(
                    info.subresource.as_str(),
                    "log" | "exec" | "attach" | "portforward" | "proxy"
                ),
                "services" | "nodes" => info.subresource == "proxy",
                _ => false,
            }
    }

    /// Answers a request that [`Streaming::serves`] claimed and that the caller found
    /// authorized for the verb of its method.
    ///
    /// # Errors
    /// The `Status` the client gets instead of a connection.
    pub(crate) async fn connect(
        &self,
        parts: &Parts,
        body: Incoming,
        info: &RequestInfo,
        user: &UserInfo,
        authorizer: &dyn Authorizer,
        hold: (Arc<ConnectionInfo>, Option<Audited>),
    ) -> Result<Response<Body>, Status> {
        let caller = Caller {
            info,
            user,
            authorizer,
            remote: hold.0.remote_addr.ip(),
        };
        // For as long as it is held, the connection counts against the server's limit
        // and the request is not over for the audit log.
        self.answer(parts, body, &caller, hold).await
    }

    async fn answer(
        &self,
        parts: &Parts,
        body: Incoming,
        caller: &Caller<'_>,
        hold: impl Send + 'static,
    ) -> Result<Response<Body>, Status> {
        let Caller {
            info,
            user,
            authorizer,
            remote,
        } = *caller;
        let query = parts.uri.query().unwrap_or_default();
        let mut forward = match (info.resource.as_str(), info.subresource.as_str()) {
            ("pods", "log") => {
                if parts.method != Method::GET {
                    return Err(method_not_supported(info));
                }
                return self.log(parts, info, query, hold).await;
            }
            ("pods", "proxy") => self.proxy(parts, 7, |objects| {
                location::pod_proxy(objects, &info.namespace, &info.name)
            })?,
            ("services", "proxy") => self.proxy(parts, 7, |objects| {
                let rotation = self.rotation.fetch_add(1, Ordering::Relaxed);
                location::service_proxy(objects, &info.namespace, &info.name, rotation)
            })?,
            ("nodes", "proxy") => {
                // Through the node's API a session into a container opens with a GET
                // too; it is a `create` here as it is on the pod.
                if kubelet_session(&info.parts) {
                    let attributes = Attributes {
                        verb: "create",
                        ..Attributes::new(user, info)
                    };
                    let authorization = settled(|| authorizer.authorize(&attributes)).await?;
                    if !authorization.is_allowed() {
                        return Err(Status::forbidden(
                            &GroupResource::new("", "nodes"),
                            &info.name,
                            forbidden_message(&attributes, &authorization.explanation()),
                        ));
                    }
                }
                let backend = location::node_proxy(&*self.objects, &info.name).await?;
                self.proxy(parts, 5, |_| Ok(backend))?
            }
            _ => {
                if !matches!(parts.method, Method::GET | Method::POST) {
                    return Err(method_not_supported(info));
                }
                // Opening a session changes what runs in a pod, whatever the method
                // that asks for it: a WebSocket client can only send GET.
                let attributes = Attributes {
                    verb: "create",
                    ..Attributes::new(user, info)
                };
                let authorization = settled(|| authorizer.authorize(&attributes)).await?;
                if !authorization.is_allowed() {
                    return Err(Status::forbidden(
                        &GroupResource::new("", "pods"),
                        &info.name,
                        forbidden_message(&attributes, &authorization.explanation()),
                    ));
                }
                self.session(info, query)?
            }
        };
        let (kind, options) = connect_options(info, query);
        let admitted = self
            .objects
            .admit_connect(user, info, kind, options.clone())
            .await?;
        // Admission may change what a session runs or attaches to: the session is the
        // one it settled on.
        if admitted != options && matches!(kind, "PodExecOptions" | "PodAttachOptions") {
            forward = self.session(info, &admitted_query(query, &admitted))?;
        }
        self.transport
            .forward(forward, parts, body, remote, hold)
            .await
    }

    fn proxy<'a>(
        &self,
        parts: &'a Parts,
        segments: usize,
        backend: impl FnOnce(&dyn Objects) -> Result<Backend, Status>,
    ) -> Result<Forward<'a>, Status> {
        let (prefix, path) = proxy_path(parts.uri.path(), segments);
        Ok(Forward {
            backend: backend(&*self.objects)?,
            path,
            query: parts.uri.query().map(Into::into),
            rewrite: Some(prefix),
            upgrade_required: false,
            response_timeout: PROXY_TIMEOUT,
        })
    }

    /// Where an exec, attach or port forward request continues at the kubelet.
    fn session(&self, info: &RequestInfo, query: &str) -> Result<Forward<'static>, Status> {
        let pod = self
            .objects
            .get("pods", Some(&info.namespace), &info.name)?;
        let (namespace, name) = (&info.namespace, &info.name);
        let (path, kubelet_query) = if info.subresource == "portforward" {
            (
                format!("/portForward/{namespace}/{name}"),
                port_query(query)?,
            )
        } else {
            let requested = query::values(query, "container").next().unwrap_or_default();
            let container = location::container(&pod, &requested)?;
            let exec = info.subresource == "exec";
            let action = if exec { "exec" } else { "attach" };
            (
                format!("/{action}/{namespace}/{name}/{container}"),
                stream_query(query, exec),
            )
        };
        let backend = location::kubelet_of(&*self.objects, &pod)?.ok_or_else(|| {
            Status::bad_request(format!("pod {name} does not have a host assigned"))
        })?;
        Ok(Forward {
            backend,
            path,
            query: Some(kubelet_query.into()),
            rewrite: None,
            upgrade_required: true,
            response_timeout: SESSION_TIMEOUT,
        })
    }

    async fn log(
        &self,
        parts: &Parts,
        info: &RequestInfo,
        query: &str,
        hold: impl Send + 'static,
    ) -> Result<Response<Body>, Status> {
        let websocket = websocket::is_request(&parts.headers);
        let options = log_options(query, &info.name)?;
        let pod = self
            .objects
            .get("pods", Some(&info.namespace), &info.name)?;
        let container = location::container(&pod, &options.container)?;
        let mut answer = Response::new(empty());
        answer
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        // A pod that runs nowhere has written nothing.
        let Some(backend) = location::kubelet_of(&*self.objects, &pod)? else {
            if websocket {
                return websocket::answer(parts, None, hold);
            }
            return Ok(answer);
        };
        let mut target = format!(
            "/containerLogs/{}/{}/{container}",
            info.namespace, info.name
        );
        if !options.query.is_empty() {
            target.push('?');
            target.push_str(&options.query);
        }
        let mut request = Request::new(empty());
        *request.uri_mut() = target
            .parse()
            .map_err(|_| Status::bad_request("invalid log request"))?;
        if let Ok(host) = HeaderValue::from_str(&backend.authority()) {
            request.headers_mut().insert(http::header::HOST, host);
        }
        let response = self
            .transport
            .send(&backend, request, LOG_TIMEOUT)
            .await
            .map_err(Status::internal_error)?;
        let status = response.status();
        if status.is_success() && websocket {
            return websocket::answer(parts, Some(response.into_body()), hold);
        }
        if status.is_success() {
            // Each chunk goes out as it arrives, so that a followed log is live.
            *answer.body_mut() = response.into_body().map_err(BoxError::from).boxed();
            return Ok(answer);
        }
        let refusal = Limited::new(response.into_body(), MAX_REFUSAL)
            .collect()
            .await
            .map(|body| String::from_utf8_lossy(&body.to_bytes()).trim().to_owned())
            .unwrap_or_default();
        Err(match status {
            StatusCode::BAD_REQUEST => Status::bad_request(refusal),
            StatusCode::NOT_FOUND => Status {
                code: 404,
                reason: Reason::NotFound,
                message: refusal,
                details: None,
            },
            _ => Status::internal_error(refusal),
        })
    }
}

/// Whether the path behind a node's `proxy` subresource (`[nodes, name, proxy, ...]`)
/// starts a command in a container or opens streams into one.
fn kubelet_session(parts: &[String]) -> bool {
    let first = parts.iter().skip(3).find(|segment| !segment.is_empty());
    first.is_some_and(|segment| {
        ["exec", "attach", "portforward", "run", "cri"]
            .iter()
            .any(|session| segment.eq_ignore_ascii_case(session))
    })
}

#[cfg(test)]
mod kubelet_session_tests {
    use super::kubelet_session;

    #[test]
    fn sessions_behind_the_node_proxy_are_recognised() {
        let parts = |path: &str| -> Vec<String> {
            let rest = path.split('/').map(str::to_owned);
            ["nodes", "n", "proxy"]
                .map(str::to_owned)
                .into_iter()
                .chain(rest)
                .collect()
        };
        for path in [
            "exec/ns/pod/c",
            "attach/ns/pod/c",
            "portForward/ns/pod",
            "run/ns/pod/c",
        ] {
            assert!(kubelet_session(&parts(path)), "{path}");
        }
        assert!(kubelet_session(&parts("/exec/ns/pod/c")));
        for path in ["pods", "metrics", "logs/exec", "stats/summary", ""] {
            assert!(!kubelet_session(&parts(path)), "{path}");
        }
    }
}
