//! A node's certificates: asked for through the certificates API, kept in owner-only
//! files, and replaced before they expire.
//!
//! The private key is written down before the request is filed, and the request is named
//! after the key, so a process that restarts while waiting finds both again. A certificate
//! is used only if it certifies that key and names this node; the serving certificate
//! must also verify under the cluster's server authority. The client certificate is for
//! the server to verify: the node does not know the client authority before it is a
//! client.
//!
//! The cluster has one authority for what is served and one for what clients present.
//! Both are published, and a node keeps a copy of each: the server authorities to verify
//! the API server with from the next start on, the client authorities to verify the
//! callers of its own endpoint with.

use std::fmt::Write as _;
use std::io::Write as _;
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use futures_core::Stream;
use rustls_pki_types::CertificateDer;
use serde::Deserialize;
use serde_json::json;
use v8s_api::client::{Client, Object, WatchEvent, WatchOptions, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::status::Reason;
use v8s_crypto::alg::KeyType;
use v8s_crypto::cert::{LeafSpec, TrustBundle, Usage, certifies, inspect};
use v8s_crypto::key::PrivateKey;

use crate::config::{
    Credentials, Error, Server, Servers, Token, certificates_from_pem, private_key_from_pem, read,
};
use crate::connection::jitter;
use crate::http::HttpClient;
use crate::join::JoinError;
use crate::servers;

#[cfg(test)]
mod tests;

/// One of the certificates of a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Identifies the node to the API server.
    Client,
    /// Identifies the node's own endpoint to the API server and to scrapers.
    Serving,
    /// Identifies the node's service proxy and pod network to the API server: a second
    /// identity that reads what those need of the whole cluster and writes nothing.
    Network,
}

impl Kind {
    fn signer_name(self) -> &'static str {
        match self {
            Self::Client => "kubernetes.io/kube-apiserver-client-kubelet",
            Self::Serving => "kubernetes.io/kubelet-serving",
            Self::Network => "vibernetes.io/node-network-client",
        }
    }

    fn usages(self) -> [&'static str; 2] {
        match self {
            Self::Client | Self::Network => ["digital signature", "client auth"],
            Self::Serving => ["digital signature", "server auth"],
        }
    }

    fn usage(self) -> Usage {
        match self {
            Self::Client | Self::Network => Usage::Client,
            Self::Serving => Usage::Server,
        }
    }

    fn file(self) -> &'static str {
        match self {
            Self::Client => "client.pem",
            Self::Serving => "serving.pem",
            Self::Network => "network.pem",
        }
    }

    /// Where the key of a request under way is kept.
    fn pending_file(self) -> &'static str {
        match self {
            Self::Client => "client.key.pending",
            Self::Serving => "serving.key.pending",
            Self::Network => "network.key.pending",
        }
    }
}

/// Who the node is in its certificates.
#[derive(Debug, Clone)]
pub(crate) struct Node {
    pub(crate) name: String,
    pub(crate) ip_addresses: Vec<IpAddr>,
}

impl Node {
    /// The user and its one group in a certificate of `kind`.
    fn subject(&self, kind: Kind) -> (String, &'static str) {
        match kind {
            Kind::Client | Kind::Serving => (format!("system:node:{}", self.name), "system:nodes"),
            Kind::Network => (
                format!("system:node-network:{}", self.name),
                "system:node-networks",
            ),
        }
    }
}

/// A certificate with its key, and when it is valid.
#[derive(Clone)]
pub(crate) struct Issued {
    pub(crate) chain: Vec<CertificateDer<'static>>,
    pub(crate) key: Arc<PrivateKey>,
    not_before: i64,
    not_after: i64,
}

impl Issued {
    pub(crate) fn is_valid_at(&self, now: i64) -> bool {
        self.not_before <= now && now < self.not_after
    }

    /// Whether the authority that signs today signed this one. The published
    /// authorities name it first; a certificate of an authority that is being replaced
    /// is renewed at once, so that the old authority can be retired.
    pub(crate) fn is_current(&self, kind: Kind, authorities: &TrustBundle) -> bool {
        let Some(issuing) = authorities.certificates().first() else {
            return true;
        };
        TrustBundle::new([issuing.clone()])
            .is_ok_and(|issuing| issuing.verify(&self.chain, kind.usage(), now()).is_ok())
    }

    pub(crate) fn credentials(&self) -> Credentials {
        Credentials::Certificate {
            chain: self.chain.clone(),
            key: self.key.clone(),
        }
    }

    /// When to replace it: after 70 to 90 percent of its life, so that the nodes of a
    /// cluster set up together do not all ask at once.
    fn renewal(&self) -> i64 {
        let life = u64::try_from(self.not_after - self.not_before).unwrap_or(0);
        let low = Duration::from_secs(life / 10 * 7);
        let high = Duration::from_secs(life / 10 * 9);
        self.not_before
            .saturating_add(i64::try_from(jitter(low, high).as_secs()).unwrap_or(i64::MAX))
    }
}

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

pub(crate) fn pem(label: &str, der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    let mut rest = body.as_str();
    while !rest.is_empty() {
        let (line, tail) = rest.split_at(rest.len().min(64));
        pem.push_str(line);
        pem.push('\n');
        rest = tail;
    }
    pem.push_str("-----END ");
    pem.push_str(label);
    pem.push_str("-----\n");
    pem
}

/// Writes a file only its owner can read, and replaces `path` with it in one step.
pub(crate) fn write_private(path: &Path, contents: &[u8]) -> Result<(), Error> {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    let tmp = path.with_file_name(name);
    let result = (|| {
        let _ = std::fs::remove_file(&tmp);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(contents)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)?;
        match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => std::fs::File::open(dir)?.sync_all(),
            _ => Ok(()),
        }
    })();
    result.map_err(|source| {
        let _ = std::fs::remove_file(&tmp);
        Error::Io {
            path: path.into(),
            source,
        }
    })
}

fn exists(path: &Path) -> Result<bool, Error> {
    path.try_exists().map_err(|source| Error::Io {
        path: path.into(),
        source,
    })
}

/// Checks that a chain is what this node asked for: its key, its name and, for what
/// it serves, the cluster's server authority.
fn accept(
    chain: Vec<CertificateDer<'static>>,
    key: Arc<PrivateKey>,
    kind: Kind,
    node: &Node,
    trust: &TrustBundle,
    at: i64,
) -> Result<Issued, String> {
    let leaf = chain.first().ok_or("no certificate")?;
    if !certifies(leaf, key.public_key()) {
        return Err("it is for another key".to_owned());
    }
    let info = inspect(leaf).map_err(|e| e.to_string())?;
    if info.common_name.as_deref() != Some(&node.subject(kind).0) {
        return Err("it is for another subject".to_owned());
    }
    // Checked where it starts to be valid: its use begins now, and whether it has ended
    // is the caller's question.
    let at = at.clamp(info.not_before, info.not_after.max(info.not_before));
    if kind == Kind::Serving {
        trust
            .verify(&chain, kind.usage(), at)
            .map_err(|e| e.to_string())?;
    }
    Ok(Issued {
        chain,
        key,
        not_before: info.not_before,
        not_after: info.not_after,
    })
}

/// The certificate kept in `dir`, if there is one this node can use. It may have expired.
pub(crate) fn load(
    dir: &Path,
    kind: Kind,
    node: &Node,
    trust: &TrustBundle,
) -> Result<Option<Issued>, Error> {
    let path = dir.join(kind.file());
    if !exists(&path)? {
        return Ok(None);
    }
    let contents = read(&path)?;
    let chain = certificates_from_pem(&contents, &path)?;
    let key = Arc::new(private_key_from_pem(&contents, &path)?);
    match accept(chain, key, kind, node, trust, now()) {
        Ok(issued) => Ok(Some(issued)),
        Err(reason) => {
            tracing::warn!(path = %path.display(), reason, "ignoring stored certificate");
            Ok(None)
        }
    }
}

/// Drops the stored certificate of `kind`.
pub(crate) fn forget(dir: &Path, kind: Kind) {
    let _ = std::fs::remove_file(dir.join(kind.file()));
}

/// Whether a node has joined from `dir` before: it holds a client certificate.
pub(crate) fn is_member(dir: &Path) -> bool {
    dir.join(Kind::Client.file()).is_file()
}

/// One of the two sets of authorities the cluster publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Authorities {
    /// Sign what the API server and the nodes serve.
    Server,
    /// Sign what clients present.
    Client,
}

impl Authorities {
    fn bundle(self) -> &'static str {
        match self {
            Self::Server => "kubernetes.io:kube-apiserver-serving:authorities",
            Self::Client => "vibernetes.io:kube-apiserver-client:authorities",
        }
    }

    pub(crate) const fn file(self) -> &'static str {
        match self {
            Self::Server => "ca.crt",
            Self::Client => "client-ca.crt",
        }
    }
}

#[derive(Deserialize)]
struct Bundle {
    spec: BundleSpec,
}

#[derive(Deserialize)]
struct BundleSpec {
    #[serde(rename = "trustBundle")]
    trust_bundle: String,
}

/// The authorities as the cluster publishes them now, kept in `dir` for the next start.
/// Without an answer from the cluster: the copy an earlier start kept.
pub(crate) async fn authorities(
    client: &dyn Client,
    dir: &Path,
    which: Authorities,
) -> Result<TrustBundle, JoinError> {
    let path = dir.join(which.file());
    let bundles = ResourceScope::all(GroupVersionResource::new(
        "certificates.k8s.io",
        "v1",
        "clustertrustbundles",
    ));
    let published = match client.get(&bundles.object(which.bundle())).await {
        Ok(object) => object
            .decode::<Bundle>()
            .map_err(|e| JoinError::Authorities(e.to_string())),
        Err(status) => Err(JoinError::Api(status)),
    };
    let pem = match published {
        Ok(bundle) => bundle.spec.trust_bundle.into_bytes(),
        Err(error) if exists(&path)? => {
            tracing::warn!(%error, path = %path.display(), "using the authorities kept earlier");
            let kept = certificates_from_pem(&read(&path)?, &path)?;
            return TrustBundle::new(kept).map_err(|e| Error::from(e).into());
        }
        Err(error) => return Err(error),
    };
    let origin = Path::new(which.bundle());
    let trust = TrustBundle::new(certificates_from_pem(&pem, origin)?).map_err(Error::from)?;
    if std::fs::read(&path).ok().as_deref() != Some(&pem[..]) {
        write_private(&path, &pem)?;
    }
    Ok(trust)
}

fn store(dir: &Path, kind: Kind, issued: &Issued) -> Result<(), Error> {
    let mut contents = pem("PRIVATE KEY", issued.key.pkcs8().secret_pkcs8_der());
    for certificate in &issued.chain {
        contents.push_str(&pem("CERTIFICATE", certificate));
    }
    write_private(&dir.join(kind.file()), contents.as_bytes())?;
    let _ = std::fs::remove_file(dir.join(kind.pending_file()));
    Ok(())
}

/// The key of the request under way, made now if there is none.
fn pending_key(dir: &Path, kind: Kind) -> Result<PrivateKey, Error> {
    let path = dir.join(kind.pending_file());
    if exists(&path)? {
        match private_key_from_pem(&read(&path)?, &path) {
            Ok(key) => return Ok(key),
            Err(error) => tracing::warn!(%error, "replacing unreadable pending key"),
        }
    }
    let key = PrivateKey::generate(KeyType::DEFAULT)?;
    write_private(
        &path,
        pem("PRIVATE KEY", key.pkcs8().secret_pkcs8_der()).as_bytes(),
    )?;
    Ok(key)
}

fn requests() -> ResourceScope {
    ResourceScope::all(GroupVersionResource::new(
        "certificates.k8s.io",
        "v1",
        "certificatesigningrequests",
    ))
}

/// The name of the request for a key: the same after a restart, another for another key.
fn request_name(key: &PrivateKey) -> String {
    let digest = URL_SAFE_NO_PAD
        .decode(key.public_key().id())
        .unwrap_or_default();
    digest
        .iter()
        .take(16)
        .fold(String::from("node-csr-"), |mut name, byte| {
            let _ = write!(name, "{byte:02x}");
            name
        })
}

#[derive(Deserialize)]
struct Request {
    #[serde(default)]
    status: RequestStatus,
}

#[derive(Deserialize, Default)]
struct RequestStatus {
    #[serde(default)]
    certificate: Option<String>,
    #[serde(default)]
    conditions: Option<Vec<Condition>>,
}

#[derive(Deserialize)]
struct Condition {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    message: String,
}

/// The PEM certificate once it is issued; an error once it never will be.
fn outcome(name: &str, object: &Object) -> Result<Option<Vec<u8>>, JoinError> {
    let request: Request = object
        .decode()
        .map_err(|e| JoinError::Issued(e.to_string()))?;
    let refused = request
        .status
        .conditions
        .unwrap_or_default()
        .into_iter()
        .find(|c| matches!(&*c.kind, "Denied" | "Failed") && c.status != "False");
    if let Some(condition) = refused {
        return Err(JoinError::Refused {
            name: name.to_owned(),
            state: condition.kind.to_lowercase(),
            message: condition.message,
        });
    }
    match request.status.certificate.as_deref() {
        None | Some("") => Ok(None),
        Some(certificate) => STANDARD
            .decode(certificate)
            .map(Some)
            .map_err(|e| JoinError::Issued(e.to_string())),
    }
}

async fn next<S: Stream + Unpin>(stream: &mut S) -> Option<S::Item> {
    std::future::poll_fn(|cx| std::pin::Pin::new(&mut *stream).poll_next(cx)).await
}

/// Waits until the request is decided and, if approved, signed.
async fn issued(client: &dyn Client, name: &str, mut object: Object) -> Result<Vec<u8>, JoinError> {
    let scope = requests();
    loop {
        if let Some(certificate) = outcome(name, &object)? {
            return Ok(certificate);
        }
        let options = WatchOptions {
            field_selector: Some(format!("metadata.name={name}")),
            resource_version: Some(object.meta.resource_version.to_string()),
            ..WatchOptions::default()
        };
        if let Ok(mut events) = client.watch(&scope, &options).await {
            while let Some(Ok(event)) = next(&mut events).await {
                match event {
                    WatchEvent::Added(changed) | WatchEvent::Modified(changed) => {
                        if let Some(certificate) = outcome(name, &changed)? {
                            return Ok(certificate);
                        }
                    }
                    WatchEvent::Deleted(_) => {
                        return Err(JoinError::Refused {
                            name: name.to_owned(),
                            state: "deleted".to_owned(),
                            message: String::new(),
                        });
                    }
                    WatchEvent::Bookmark { .. } => {}
                }
            }
        }
        tokio::time::sleep(jitter(Duration::from_secs(1), Duration::from_secs(2))).await;
        object = client.get(&scope.object(name)).await?;
    }
}

/// Asks for a certificate, waits for it and stores it.
pub(crate) async fn request(
    client: &dyn Client,
    dir: &Path,
    kind: Kind,
    node: &Node,
    trust: &TrustBundle,
) -> Result<Issued, JoinError> {
    let key = pending_key(dir, kind)?;
    let (user, group) = node.subject(kind);
    let dns_names = match kind {
        Kind::Client | Kind::Network => Vec::new(),
        Kind::Serving => vec![node.name.clone()],
    };
    let ip_addresses: &[IpAddr] = match kind {
        Kind::Client | Kind::Network => &[],
        Kind::Serving => &node.ip_addresses,
    };
    let spec = LeafSpec {
        common_name: &user,
        organization: Some(group),
        usage: kind.usage(),
        dns_names: &dns_names,
        ip_addresses,
    };
    let der = v8s_crypto::csr::create(&spec, &key).map_err(Error::from)?;
    let name = request_name(&key);
    let body = json!({
        "apiVersion": "certificates.k8s.io/v1",
        "kind": "CertificateSigningRequest",
        "metadata": {"name": name},
        "spec": {
            "request": STANDARD.encode(pem("CERTIFICATE REQUEST", &der)),
            "signerName": kind.signer_name(),
            "usages": kind.usages(),
        },
    });
    let scope = requests();
    let created = client
        .create(
            &scope,
            Bytes::from(body.to_string()),
            &WriteOptions::default(),
        )
        .await;
    let object = match created {
        Ok(object) => object,
        Err(status) if status.reason == Reason::AlreadyExists => {
            client.get(&scope.object(&*name)).await?
        }
        Err(status) => return Err(status.into()),
    };
    tracing::info!(name, signer = kind.signer_name(), "waiting for certificate");

    let abandon = |error: JoinError| {
        // The next attempt starts over with a new key and so a new request.
        let _ = std::fs::remove_file(dir.join(kind.pending_file()));
        error
    };
    let certificate = match issued(client, &name, object).await {
        Ok(certificate) => certificate,
        Err(error @ (JoinError::Refused { .. } | JoinError::Issued(_))) => {
            return Err(abandon(error));
        }
        Err(error) => return Err(error),
    };
    let chain = certificates_from_pem(&certificate, Path::new("issued certificate"))
        .map_err(|e| abandon(JoinError::Issued(e.to_string())))?;
    let issued = accept(chain, Arc::new(key), kind, node, trust, now())
        .map_err(|reason| abandon(JoinError::Issued(reason)))?;
    store(dir, kind, &issued)?;
    Ok(issued)
}

/// The certificate a node serves its own endpoint with.
#[derive(Clone)]
pub struct ServingCertificate {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: Arc<PrivateKey>,
}

/// Keeps a node's certificates current. Nothing happens until [`Rotation::run`] is polled.
pub struct Rotation {
    pub(crate) client: HttpClient,
    pub(crate) dir: PathBuf,
    pub(crate) node: Node,
    pub(crate) current: Issued,
    /// What to fall back on should the client certificate expire unrenewed.
    pub(crate) token: Option<Token>,
    pub(crate) serving: tokio::sync::watch::Sender<Option<ServingCertificate>>,
    pub(crate) client_trust: TrustBundle,
    /// The server authorities as published at this start, when the cluster answered.
    pub(crate) server_trust: Option<TrustBundle>,
    /// The client of the node's network identity and its certificate.
    pub(crate) network: HttpClient,
    pub(crate) network_current: Issued,
    /// The servers both clients turn to, and those of them named at start.
    pub(crate) servers: Servers,
    pub(crate) named: Vec<Server>,
}

async fn sleep_until(deadline: i64) {
    sleep_until_by(deadline, now).await;
}

/// Waits until `clock` reads `deadline`.
async fn sleep_until_by(deadline: i64, clock: impl Fn() -> i64) {
    // In steps, as the wall clock may be set while waiting.
    loop {
        let remaining = deadline.saturating_sub(clock());
        if remaining <= 0 {
            return;
        }
        let step = u64::try_from(remaining).unwrap_or(u64::MAX).min(600);
        tokio::time::sleep(Duration::from_secs(step)).await;
    }
}

impl Rotation {
    /// The PEM file that holds the serving certificate and its key once there is one.
    #[must_use]
    pub fn serving_file(&self) -> PathBuf {
        self.dir.join(Kind::Serving.file())
    }

    /// The cluster's client authorities as of this start: whom the node's own endpoint
    /// lets in.
    #[must_use]
    pub fn client_trust(&self) -> &TrustBundle {
        &self.client_trust
    }

    /// The serving certificate: absent until the first one is issued, which needs the
    /// node to be registered, then replaced with each renewal.
    #[must_use]
    pub fn serving(&self) -> tokio::sync::watch::Receiver<Option<ServingCertificate>> {
        self.serving.subscribe()
    }

    async fn renew(&self, kind: Kind, expires: Option<i64>) -> Issued {
        let mut failures = 0u32;
        loop {
            if kind == Kind::Client
                && let (Some(expires), Some(token)) = (expires, &self.token)
                && now() >= expires
            {
                self.client
                    .set_credentials(Credentials::Token(token.clone()));
            }
            let trust = self.client.trust();
            match request(&self.client, &self.dir, kind, &self.node, trust).await {
                Ok(issued) => return issued,
                Err(error) => {
                    failures += 1;
                    tracing::warn!(%error, signer = kind.signer_name(), "no certificate yet");
                    // A refusal is not reconsidered within seconds.
                    let pause = jitter(Duration::from_secs(15), Duration::from_secs(30));
                    tokio::time::sleep(pause * failures.min(10)).await;
                }
            }
        }
    }

    async fn client_certificate(&self) {
        let mut current = self.current.clone();
        let mut due = !current.is_current(Kind::Client, &self.client_trust);
        loop {
            if !std::mem::take(&mut due) {
                sleep_until(current.renewal()).await;
            }
            // The old certificate stays in use and on disk until the new one is stored.
            current = self.renew(Kind::Client, Some(current.not_after)).await;
            self.client.set_credentials(current.credentials());
            tracing::info!("client certificate renewed");
        }
    }

    async fn serving_certificate(&self) {
        let trust = self.client.trust();
        let stored = load(&self.dir, Kind::Serving, &self.node, trust)
            .ok()
            .flatten()
            .filter(|stored| stored.is_valid_at(now()) && now() < stored.renewal())
            .filter(|stored| {
                self.server_trust
                    .as_ref()
                    .is_none_or(|published| stored.is_current(Kind::Serving, published))
            });
        let mut current = match stored {
            Some(stored) => stored,
            None => self.renew(Kind::Serving, None).await,
        };
        loop {
            self.serving.send_replace(Some(ServingCertificate {
                chain: current.chain.clone(),
                key: current.key.clone(),
            }));
            sleep_until(current.renewal()).await;
            current = self.renew(Kind::Serving, None).await;
            tracing::info!("serving certificate renewed");
        }
    }

    async fn network_certificate(&self) {
        let mut current = self.network_current.clone();
        let mut due = !current.is_current(Kind::Network, &self.client_trust);
        loop {
            if !std::mem::take(&mut due) {
                sleep_until(current.renewal()).await;
            }
            current = self.renew(Kind::Network, None).await;
            self.network.set_credentials(current.credentials());
            tracing::info!("network client certificate renewed");
        }
    }

    /// Renews the certificates and follows the cluster's servers for as long as it is
    /// polled.
    pub async fn run(self) {
        tokio::join!(
            self.client_certificate(),
            self.serving_certificate(),
            self.network_certificate(),
            // Read as the network identity, which may list the slices of a Service.
            servers::follow(&self.network, &self.servers, &self.named, &self.dir),
        );
    }
}
