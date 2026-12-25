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

use self::location::Objects;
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

/// The options of a session that are flags, and what the kubelet calls them.
const STREAMS: [(&str, &str); 4] = [
    ("stdin", "input"),
    ("stdout", "output"),
    ("stderr", "error"),
    ("tty", "tty"),
];

/// What a connect request asks for, as the options object admission sees, and its kind.
/// The connection is made from the object admission answers with and from no other word
/// of the request but the query a proxy passes on.
fn connect_options(info: &RequestInfo, query: &str) -> Result<(&'static str, Value), Status> {
    let kind = match (info.resource.as_str(), info.subresource.as_str()) {
        ("pods", "exec") => "PodExecOptions",
        ("pods", "attach") => "PodAttachOptions",
        ("pods", "portforward") => "PodPortForwardOptions",
        ("pods", _) => "PodProxyOptions",
        ("services", _) => "ServiceProxyOptions",
        _ => "NodeProxyOptions",
    };
    let mut options = json!({"apiVersion": "v1", "kind": kind});
    match kind {
        "PodExecOptions" | "PodAttachOptions" => {
            let container = query::values(query, "container").next();
            if let Some(container) = container.filter(|container| !container.is_empty()) {
                options["container"] = container.into();
            }
            for (stream, _) in STREAMS {
                if query::flag(query, stream) == Some(true) {
                    options[stream] = true.into();
                }
            }
            if kind == "PodExecOptions" {
                options["command"] = query::values(query, "command").collect();
            }
        }
        "PodPortForwardOptions" => {
            let ports = ports(query)?;
            if !ports.is_empty() {
                options["ports"] = ports.into();
            }
        }
        _ => {
            let path = proxied_path(info);
            if !path.is_empty() {
                options["path"] = path.into();
            }
        }
    }
    Ok((kind, options))
}

/// The ports of a port forward request: each value of `ports` may hold several.
fn ports(query: &str) -> Result<Vec<u16>, Status> {
    let mut ports = Vec::new();
    for value in query::values(query, "ports") {
        for port in value.split(',') {
            let refused = |reason: &str| {
                Status::bad_request(format!(
                    "cannot convert to []int32: strconv.ParseUint: parsing {port:?}: {reason}"
                ))
            };
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return Err(refused("invalid syntax"));
            }
            let port = port
                .parse::<u16>()
                .map_err(|_| refused("value out of range"))?;
            ports.push(port);
        }
    }
    Ok(ports)
}

/// What a proxy request asks of its backend, decoded and without `.` and `..` segments,
/// so that what is judged is what the backend gets. Empty for the bare proxy.
fn proxied_path(info: &RequestInfo) -> String {
    let below = info.parts.get(3..).unwrap_or_default().join("/");
    if below.is_empty() && !info.path.ends_with('/') {
        return below;
    }
    clean_path(&below, info.path.ends_with('/'))
}

fn clean_path(path: &str, is_directory: bool) -> String {
    let mut path = rewrite::clean(path);
    if is_directory && !path.ends_with('/') {
        path.push('/');
    }
    path
}

/// Escapes a path as Go's `net/url` does.
fn escaped(path: &str) -> String {
    let mut escaped = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~$&+,/:;=@".contains(&byte) {
            escaped.push(char::from(byte));
        } else {
            escaped.push_str(&format!("%{byte:02X}"));
        }
    }
    escaped
}

/// The kubelet's query for the session `options` describe.
fn session_query(options: &Value) -> String {
    let mut kubelet = String::new();
    for (option, parameter) in STREAMS {
        if options.get(option).and_then(Value::as_bool) == Some(true) {
            add(&mut kubelet, parameter, "1");
        }
    }
    let list = |key: &str| {
        options
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    };
    for argument in list("command").filter_map(Value::as_str) {
        add(&mut kubelet, "command", argument);
    }
    let ports: Vec<String> = list("ports").map(Value::to_string).collect();
    if !ports.is_empty() {
        add(&mut kubelet, "port", &ports.join(","));
    }
    kubelet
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
        if query::flag(query, key) == Some(true) {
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

/// The path of a proxy request up to its first `segments` segments: what addresses the
/// proxy, as the client spelled it.
fn proxy_prefix(path: &str, segments: usize) -> &str {
    let end = path.match_indices('/').nth(segments);
    &path[..end.map_or(path.len(), |(at, _)| at)]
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
                "pods" => {
                    let subresource = info.subresource.as_str();
                    info.in_namespace
                        && matches!(
                            subresource,
                            "log" | "exec" | "attach" | "portforward" | "proxy"
                        )
                }
                "services" => info.in_namespace && info.subresource == "proxy",
                "nodes" => !info.in_namespace && info.subresource == "proxy",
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
        if info.resource == "pods" && info.subresource == "log" {
            if parts.method != Method::GET {
                return Err(method_not_supported(info));
            }
            return self.log(parts, info, query, hold).await;
        }
        let is_proxy = info.subresource == "proxy";
        if !is_proxy && !matches!(parts.method, Method::GET | Method::POST) {
            return Err(method_not_supported(info));
        }
        let (kind, options) = connect_options(info, query)?;
        // Opening a session changes what runs in a pod, whatever the method that asks for
        // it: a WebSocket client can only send GET. Through the node's API it is the same.
        let path = text(&options, "path");
        if !is_proxy || (info.resource == "nodes" && kubelet_session(path)) {
            let attributes = Attributes {
                verb: "create",
                ..Attributes::new(user, info)
            };
            let authorization = settled(|| authorizer.authorize(&attributes)).await?;
            if !authorization.is_allowed() {
                return Err(Status::forbidden(
                    &GroupResource::new("", info.resource.as_str()),
                    &info.name,
                    forbidden_message(&attributes, &authorization.explanation()),
                ));
            }
        }
        let admitted = self
            .objects
            .admit_connect(user, info, kind, options)
            .await?;
        let forward = if is_proxy {
            self.proxy(parts, info, &admitted).await?
        } else {
            self.session(info, &admitted)?
        };
        self.transport
            .forward(forward, parts, body, remote, hold)
            .await
    }

    async fn proxy<'a>(
        &self,
        parts: &'a Parts,
        info: &RequestInfo,
        options: &Value,
    ) -> Result<Forward<'a>, Status> {
        let (namespace, name) = (&info.namespace, &info.name);
        let (backend, segments) = match info.resource.as_str() {
            "pods" => (location::pod_proxy(&*self.objects, namespace, name)?, 7),
            "services" => {
                let rotation = self.rotation.fetch_add(1, Ordering::Relaxed);
                let objects = &*self.objects;
                let backend = location::service_proxy(objects, namespace, name, rotation)?;
                (backend, 7)
            }
            _ => (location::node_proxy(&*self.objects, name).await?, 5),
        };
        // Admission may have written another path, which stays below the root as well.
        let path = text(options, "path");
        let path = if path.is_empty() {
            String::new()
        } else {
            escaped(&clean_path(path, path.ends_with('/')))
        };
        Ok(Forward {
            backend,
            path,
            query: parts.uri.query().map(Into::into),
            rewrite: Some(proxy_prefix(parts.uri.path(), segments)),
            upgrade_required: false,
            response_timeout: PROXY_TIMEOUT,
        })
    }

    /// Where an exec, attach or port forward request continues at the kubelet.
    fn session(&self, info: &RequestInfo, options: &Value) -> Result<Forward<'static>, Status> {
        let pod = self
            .objects
            .get("pods", Some(&info.namespace), &info.name)?;
        let (namespace, name) = (&info.namespace, &info.name);
        let path = if info.subresource == "portforward" {
            format!("/portForward/{namespace}/{name}")
        } else {
            let container = location::container(&pod, text(options, "container"))?;
            let action = &info.subresource;
            format!("/{action}/{namespace}/{name}/{container}")
        };
        let backend = location::kubelet_of(&*self.objects, &pod)?.ok_or_else(|| {
            Status::bad_request(format!("pod {name} does not have a host assigned"))
        })?;
        Ok(Forward {
            backend,
            path,
            query: Some(session_query(options).into()),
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

fn text<'a>(options: &'a Value, key: &str) -> &'a str {
    options.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// Whether the path behind a node's `proxy` subresource starts a command in a container
/// or opens streams into one.
fn kubelet_session(path: &str) -> bool {
    let first = path.split('/').find(|segment| !segment.is_empty());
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
        for path in [
            "/exec/ns/pod/c",
            "/attach/ns/pod/c",
            "/portForward/ns/pod",
            "/run/ns/pod/c",
        ] {
            assert!(kubelet_session(path), "{path}");
        }
        for path in ["/pods", "/metrics", "/logs/exec", "/stats/summary", "/", ""] {
            assert!(!kubelet_session(path), "{path}");
        }
    }
}
