//! A node's certificates: asked for through the certificates API, kept in owner-only
//! files, and replaced before they expire.
//!
//! The private key is written down before the request is filed, and the request is named
//! after the key, so a process that restarts while waiting finds both again. A certificate
//! is used only if it certifies that key and names this node. Whether its authority is
//! trusted is for those to say who are shown it.
//!
//! The cluster gives a node name to the key that joined first, and takes a certificate
//! only while it knows the key. A node whose certificate it does not take any more, since
//! that has expired or the cluster was restored from before the node joined, asks for
//! another through its join token with the same key. The other certificates of a node
//! follow its client certificate, so that the cluster knows all keys of a node or none.
//!
//! The cluster has an authority for the API server, one for what nodes serve and one for
//! what clients present. All are published. A node keeps a copy of two: the server
//! authorities to verify the API server with, the client authorities to verify the
//! callers of its own endpoint with. A node that is a member starts with its copies and
//! takes over what the cluster publishes once a server answers.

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
    Config, Credentials, Error, Server, Servers, Token, certificates_from_pem,
    private_key_from_pem, read,
};
use crate::connection::jitter;
use crate::http::HttpClient;
use crate::join::{JoinError, JoinToken};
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
        self.after(jitter(self.tenths_of_life(7), self.tenths_of_life(9)))
    }

    /// When to replace it if the client certificate, which it follows, was not replaced
    /// by then.
    fn latest_renewal(&self) -> i64 {
        self.after(self.tenths_of_life(9))
    }

    fn tenths_of_life(&self, tenths: u64) -> Duration {
        let life = u64::try_from(self.not_after - self.not_before).unwrap_or(0);
        Duration::from_secs(life / 10 * tenths)
    }

    fn after(&self, time: Duration) -> i64 {
        self.not_before
            .saturating_add(i64::try_from(time.as_secs()).unwrap_or(i64::MAX))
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

/// Checks that a chain is what this node asked for: its key and its name.
fn accept(
    chain: Vec<CertificateDer<'static>>,
    key: Arc<PrivateKey>,
    kind: Kind,
    node: &Node,
) -> Result<Issued, String> {
    let leaf = chain.first().ok_or("no certificate")?;
    if !certifies(leaf, key.public_key()) {
        return Err("it is for another key".to_owned());
    }
    let info = inspect(leaf).map_err(|e| e.to_string())?;
    if info.common_name.as_deref() != Some(&node.subject(kind).0) {
        return Err("it is for another subject".to_owned());
    }
    Ok(Issued {
        chain,
        key,
        not_before: info.not_before,
        not_after: info.not_after,
    })
}

/// The certificate kept in `dir`, if there is one this node can use. It may have expired.
pub(crate) fn load(dir: &Path, kind: Kind, node: &Node) -> Result<Option<Issued>, Error> {
    let path = dir.join(kind.file());
    if !exists(&path)? {
        return Ok(None);
    }
    let contents = read(&path)?;
    let chain = certificates_from_pem(&contents, &path)?;
    let key = Arc::new(private_key_from_pem(&contents, &path)?);
    match accept(chain, key, kind, node) {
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

/// Where the key of a client certificate is kept that the cluster did not take.
const SET_ASIDE: &str = "client.key.held";

/// Drops the stored client certificate and keeps its key, to which the cluster may have
/// given the node name.
pub(crate) fn set_aside(dir: &Path) {
    let (stored, aside) = (dir.join(Kind::Client.file()), dir.join(SET_ASIDE));
    let _ = std::fs::rename(stored, aside);
}

/// The key [`set_aside`] kept.
pub(crate) fn key_set_aside(dir: &Path) -> Result<Option<Arc<PrivateKey>>, Error> {
    let path = dir.join(SET_ASIDE);
    if !exists(&path)? {
        return Ok(None);
    }
    let key = private_key_from_pem(&read(&path)?, &path)?;
    Ok(Some(Arc::new(key)))
}

/// Whether a node has joined from `dir` before: it holds a client certificate.
pub(crate) fn is_member(dir: &Path) -> bool {
    dir.join(Kind::Client.file()).is_file()
}

/// One of the sets of authorities the cluster publishes that a node keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Authorities {
    /// Sign what the API server serves.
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

/// The authorities an earlier start kept in `dir`, if it kept any.
pub(crate) fn kept_authorities(
    dir: &Path,
    which: Authorities,
) -> Result<Option<TrustBundle>, JoinError> {
    let path = dir.join(which.file());
    if !exists(&path)? {
        return Ok(None);
    }
    let kept = certificates_from_pem(&read(&path)?, &path)?;
    Ok(Some(TrustBundle::new(kept).map_err(Error::from)?))
}

/// The published bundle of the authorities that sign what nodes serve.
const KUBELET_BUNDLE: &str = "kubernetes.io:kubelet-serving:authorities";

/// The authorities in a published bundle, and the PEM text of them.
async fn bundle(client: &dyn Client, name: &str) -> Result<(TrustBundle, Vec<u8>), JoinError> {
    let bundles = ResourceScope::all(GroupVersionResource::new(
        "certificates.k8s.io",
        "v1",
        "clustertrustbundles",
    ));
    let object = client
        .get(&bundles.object(name))
        .await
        .map_err(JoinError::Api)?;
    let bundle = object
        .decode::<Bundle>()
        .map_err(|e| JoinError::Authorities(e.to_string()))?;
    let pem = bundle.spec.trust_bundle.into_bytes();
    let certificates = certificates_from_pem(&pem, Path::new(name))?;
    let trust = TrustBundle::new(certificates).map_err(Error::from)?;
    Ok((trust, pem))
}

/// The authorities as the cluster publishes them now, kept in `dir` for the next start.
pub(crate) async fn authorities(
    client: &dyn Client,
    dir: &Path,
    which: Authorities,
) -> Result<TrustBundle, JoinError> {
    let path = dir.join(which.file());
    let (trust, pem) = bundle(client, which.bundle()).await?;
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
    if kind == Kind::Client {
        let _ = std::fs::remove_file(dir.join(SET_ASIDE));
    }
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

/// Waits until the request is decided and, if approved, signed, for as long as the
/// cluster knows the request and hears who asks.
async fn issued(client: &dyn Client, name: &str, mut object: Object) -> Result<Vec<u8>, JoinError> {
    let scope = requests();
    let mut failures = 0u32;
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
        let pause = jitter(Duration::from_secs(1), Duration::from_secs(2));
        tokio::time::sleep(pause * (failures + 1).min(15)).await;
        match client.get(&scope.object(name)).await {
            Ok(current) => {
                object = current;
                failures = 0;
            }
            Err(status) if matches!(status.code, 401 | 403 | 404) => return Err(status.into()),
            // A server that restarts, or none that answers: the request is still there.
            Err(status) => {
                failures += 1;
                tracing::warn!(name, %status, "still waiting for the certificate");
            }
        }
    }
}

/// Asks for a certificate, waits for it and stores it: for the key the node `held`, or
/// else for a new one.
pub(crate) async fn request(
    client: &dyn Client,
    dir: &Path,
    kind: Kind,
    node: &Node,
    held: Option<Arc<PrivateKey>>,
) -> Result<Issued, JoinError> {
    let is_new = held.is_none();
    let key = match held {
        Some(key) => key,
        None => Arc::new(pending_key(dir, kind)?),
    };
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
    let mut name = request_name(&key);
    if !is_new {
        // The request the key had its last certificate from may still be there.
        let _ = write!(name, "-{}", now());
    }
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
        if is_new {
            let _ = std::fs::remove_file(dir.join(kind.pending_file()));
        }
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
    let issued =
        accept(chain, key, kind, node).map_err(|reason| abandon(JoinError::Issued(reason)))?;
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
    /// What to fall back on should the cluster not take the client certificate any more.
    pub(crate) token: Option<Token>,
    pub(crate) token_file: Option<PathBuf>,
    pub(crate) serving: tokio::sync::watch::Sender<Option<ServingCertificate>>,
    /// Told of every new client certificate; the others follow it.
    pub(crate) renewed: tokio::sync::watch::Sender<()>,
    /// Whom the node's own endpoint lets in: the kept client authorities, then the
    /// published ones.
    pub(crate) client_trust: tokio::sync::watch::Sender<TrustBundle>,
    /// What the cluster publishes, once it has told: a node that starts from the
    /// authorities it kept does not wait for the cluster to answer.
    pub(crate) published: tokio::sync::watch::Sender<Option<Published>>,
    /// Whether the server authorities come from the cluster; not when the operator
    /// names a file of them.
    pub(crate) follows_server_authorities: bool,
    /// The client of the node's network identity and its certificate.
    pub(crate) network: HttpClient,
    pub(crate) network_current: Issued,
    /// The servers both clients turn to, and those of them named at start.
    pub(crate) servers: Servers,
    pub(crate) named: Vec<Server>,
}

/// The cluster's authorities as it published them. The server authorities are absent
/// when the cluster's are not followed or it did not tell them.
#[derive(Clone)]
pub(crate) struct Published {
    pub(crate) client: TrustBundle,
    pub(crate) server: Option<TrustBundle>,
}

/// How soon a token file that was exchanged is noticed while a request waits.
const TOKEN_FILE_CHECK: Duration = Duration::from_secs(5);

/// Whether the cluster does not take the credentials of `client`. One that does not
/// answer has not said so.
async fn is_turned_away(client: &HttpClient) -> bool {
    let answer = bundle(client, Authorities::Client.bundle()).await;
    matches!(answer, Err(JoinError::Api(status)) if status.code == 401)
}

/// Resolves when the cluster stops taking the credentials of `client`.
async fn turned_away(client: &HttpClient) {
    loop {
        client.unauthorized().await;
        // The answer may have been to credentials that were replaced since.
        if is_turned_away(client).await {
            return;
        }
    }
}

/// Between two attempts to get a certificate: a refusal is not reconsidered within
/// seconds.
async fn pause(failures: u32) {
    let pause = jitter(Duration::from_secs(15), Duration::from_secs(30));
    tokio::time::sleep(pause * failures.min(10)).await;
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

    /// The cluster's client authorities, whom the node's own endpoint lets in: those
    /// the node holds at start, replaced by what the cluster publishes.
    #[must_use]
    pub fn client_trust(&self) -> tokio::sync::watch::Receiver<TrustBundle> {
        self.client_trust.subscribe()
    }

    /// Told of every new client certificate, once requests go out with it. What the
    /// cluster gave the node under an earlier one may count no more.
    #[must_use]
    pub fn client_certificates(&self) -> tokio::sync::watch::Receiver<()> {
        self.renewed.subscribe()
    }

    async fn publication(&self) -> Result<Published, JoinError> {
        let client = authorities(&self.client, &self.dir, Authorities::Client).await?;
        let server = if self.follows_server_authorities {
            Some(authorities(&self.client, &self.dir, Authorities::Server).await?)
        } else {
            None
        };
        Ok(Published { client, server })
    }

    /// Puts into force what the cluster publishes, asking until it answers unless the
    /// join already heard it.
    async fn follow_authorities(&self) {
        let heard = self.published.borrow().clone();
        let published = match heard {
            Some(published) => published,
            None => {
                let mut failures = 0u32;
                loop {
                    match self.publication().await {
                        Ok(published) => break published,
                        Err(error) => {
                            failures += 1;
                            tracing::warn!(%error, "using the authorities kept earlier");
                            let pause = jitter(Duration::from_secs(5), Duration::from_secs(10));
                            tokio::time::sleep(pause * failures.min(12)).await;
                        }
                    }
                }
            }
        };
        if let Some(server) = &published.server {
            self.client.set_trust(server.clone());
            self.network.set_trust(server.clone());
        }
        self.client_trust.send_if_modified(|held| {
            let news = held.certificates() != published.client.certificates();
            if news {
                *held = published.client.clone();
            }
            news
        });
        self.published.send_replace(Some(published));
    }

    async fn kubelet_authorities(&self) -> TrustBundle {
        loop {
            match bundle(&self.client, KUBELET_BUNDLE).await {
                Ok((authorities, _)) => return authorities,
                Err(error) => tracing::warn!(%error, "the kubelet authorities are not known"),
            }
            tokio::time::sleep(jitter(Duration::from_secs(60), Duration::from_secs(120))).await;
        }
    }

    /// Resolves when the cluster's authorities show that `issued` is of one that is
    /// being replaced, and never when it is not.
    async fn superseded(&self, kind: Kind, issued: &Issued) {
        let mut published = self.published.subscribe();
        let clients = match published.wait_for(Option::is_some).await {
            Ok(published) => published.as_ref().map(|published| published.client.clone()),
            Err(_) => None,
        };
        let authorities = match kind {
            Kind::Client | Kind::Network => clients,
            Kind::Serving => Some(self.kubelet_authorities().await),
        };
        if authorities.is_none_or(|authorities| issued.is_current(kind, &authorities)) {
            std::future::pending::<()>().await;
        }
    }

    /// The serving certificate: absent until the first one is issued, which needs the
    /// node to be registered, then replaced with each renewal.
    #[must_use]
    pub fn serving(&self) -> tokio::sync::watch::Receiver<Option<ServingCertificate>> {
        self.serving.subscribe()
    }

    /// The token to join with now: the one in the file, else the one of the start.
    fn current_token(&self) -> Option<Token> {
        let Some(file) = &self.token_file else {
            return self.token.clone();
        };
        match JoinToken::read(file) {
            Ok(read) => Some(read.token),
            Err(error) => {
                tracing::warn!(%error, "using the join token of the last start");
                self.token.clone()
            }
        }
    }

    /// Resolves when the token file holds another token than `token`.
    async fn exchanged(&self, token: &Token) {
        let Some(file) = &self.token_file else {
            return std::future::pending().await;
        };
        loop {
            tokio::time::sleep(TOKEN_FILE_CHECK).await;
            if JoinToken::read(file).is_ok_and(|read| read.token != *token) {
                return;
            }
        }
    }

    /// The next certificate of a kind that is asked for as the node, over the key it
    /// `held` or else a new one: again at once when the node has a new client certificate
    /// to ask with.
    async fn renew(
        &self,
        kind: Kind,
        held: Option<Arc<PrivateKey>>,
        renewed: &mut tokio::sync::watch::Receiver<()>,
    ) -> Issued {
        let mut failures = 0u32;
        loop {
            match request(&self.client, &self.dir, kind, &self.node, held.clone()).await {
                Ok(issued) => return issued,
                Err(error) => {
                    failures += 1;
                    tracing::warn!(%error, signer = kind.signer_name(), "no certificate yet");
                    if kind == Kind::Serving {
                        crate::metrics::serving_certificate_not_renewed();
                    }
                    tokio::select! {
                        () = pause(failures) => {}
                        Ok(()) = renewed.changed() => failures = 0,
                    }
                }
            }
        }
    }

    /// Asks through a join token for a certificate over the key the node has.
    async fn readmission(&self, token: Token, current: &Issued) -> Result<Issued, JoinError> {
        let trust = TrustBundle::clone(&self.client.trust());
        let server = self.client.server().clone();
        let mut config = Config::new(server, trust, Credentials::Token(token));
        config.servers = Some(self.servers.clone());
        let client = HttpClient::new(config)?;
        let key = Some(current.key.clone());
        request(&client, &self.dir, Kind::Client, &self.node, key).await
    }

    /// The next client certificate: asked for as the node with a new key or, once the
    /// cluster does not take the current one, through the join token. `None` when it
    /// takes the current one after all.
    async fn renew_client(&self, current: &Issued, mut refused: bool) -> Option<Issued> {
        let mut failures = 0u32;
        loop {
            let expired = now() >= current.not_after;
            let token = if refused || expired {
                self.current_token()
            } else {
                None
            };
            let asked = match token {
                Some(token) => tokio::select! {
                    asked = self.readmission(token.clone(), current) => asked,
                    // What was asked for with the old one may never be decided.
                    () = self.exchanged(&token) => continue,
                },
                None => request(&self.client, &self.dir, Kind::Client, &self.node, None).await,
            };
            let error = match asked {
                Ok(issued) => return Some(issued),
                Err(error) => error,
            };
            failures += 1;
            crate::metrics::client_certificate_not_renewed();
            tracing::warn!(%error, signer = Kind::Client.signer_name(), "no certificate yet");
            pause(failures).await;
            if refused && !expired && !is_turned_away(&self.client).await {
                return None;
            }
            refused |= matches!(&error, JoinError::Api(status) if status.code == 401);
        }
    }

    async fn client_certificate(&self) {
        let mut current = self.current.clone();
        crate::metrics::client_certificate(current.not_after);
        let mut is_first = true;
        loop {
            let renewal = current.renewal();
            let refused = tokio::select! {
                () = sleep_until(renewal) => false,
                () = self.superseded(Kind::Client, &current), if is_first => false,
                () = turned_away(&self.client) => true,
            };
            if refused {
                tracing::error!(
                    "the cluster does not take this node's certificate any more: the node is \
                     revoked, its name was given to another machine, or the cluster was \
                     restored from before it joined. Asking for another through the join token"
                );
            }
            // The old certificate stays in use and on disk until the new one is stored.
            let Some(issued) = self.renew_client(&current, refused).await else {
                continue;
            };
            current = issued;
            is_first = false;
            self.client.set_credentials(current.credentials());
            crate::metrics::client_certificate(current.not_after);
            self.renewed.send_replace(());
            tracing::info!("client certificate renewed");
        }
    }

    /// Resolves when a certificate that follows the client certificate is to be replaced.
    async fn is_due(
        &self,
        kind: Kind,
        current: &Issued,
        is_first: bool,
        renewed: &mut tokio::sync::watch::Receiver<()>,
    ) {
        tokio::select! {
            () = sleep_until(current.latest_renewal()) => {}
            () = self.superseded(kind, current), if is_first => {}
            Ok(()) = renewed.changed() => {
                // The certificates of a node are not all asked for at once.
                tokio::time::sleep(jitter(Duration::from_secs(1), Duration::from_secs(5))).await;
            }
        }
    }

    async fn serving_certificate(&self) {
        let stored = load(&self.dir, Kind::Serving, &self.node)
            .ok()
            .flatten()
            .filter(|stored| stored.is_valid_at(now()) && now() < stored.latest_renewal());
        let mut renewed = self.renewed.subscribe();
        let serve = |issued: &Issued| {
            self.serving.send_replace(Some(ServingCertificate {
                chain: issued.chain.clone(),
                key: issued.key.clone(),
            }));
        };
        // A cluster that was restored from before the key was made sends nothing to the
        // node, and does not say so: to ask for the key again makes it known.
        let held = stored.map(|stored| {
            serve(&stored);
            stored.key
        });
        let mut current = self.renew(Kind::Serving, held, &mut renewed).await;
        serve(&current);
        let mut is_first = true;
        loop {
            self.is_due(Kind::Serving, &current, is_first, &mut renewed)
                .await;
            is_first = false;
            current = self.renew(Kind::Serving, None, &mut renewed).await;
            tracing::info!("serving certificate renewed");
            serve(&current);
        }
    }

    async fn network_certificate(&self) {
        let mut current = self.network_current.clone();
        let mut renewed = self.renewed.subscribe();
        let mut is_first = true;
        loop {
            tokio::select! {
                () = self.is_due(Kind::Network, &current, is_first, &mut renewed) => {}
                () = turned_away(&self.network) => {}
            }
            is_first = false;
            current = self.renew(Kind::Network, None, &mut renewed).await;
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
            self.follow_authorities(),
            // Read as the network identity, which may list the slices of a Service.
            servers::follow(&self.network, &self.servers, &self.named, &self.dir),
        );
    }
}
