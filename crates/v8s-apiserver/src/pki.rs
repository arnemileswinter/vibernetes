//! Cluster PKI: the certificate authorities and the service-account signing
//! keys are created on first start and kept as owner-only files. Leaf
//! certificates are never stored; they are issued anew on every start and
//! re-issued while the process runs.
//!
//! Files in the PKI directory, all PEM:
//!
//! - `server-ca.key`, `kubelet-ca.key`, `client-ca.key`, `front-proxy-ca.key`:
//!   the PKCS#8 key of the issuing authority. The server authority signs the API
//!   server's serving certificate and nothing else. The kubelet authority signs
//!   what the nodes serve; only who calls kubelets trusts it, so that no
//!   certificate a node asks for passes for the API server's. The client
//!   authority signs what is presented: every client certificate. None is
//!   trusted in another's role.
//! - `server-ca.crt`, `kubelet-ca.crt`, `client-ca.crt`, `front-proxy-ca.crt`:
//!   every trusted authority certificate. The one belonging to the key issues;
//!   the others are still (or already) trusted while an authority is replaced.
//! - `sa.key`: PKCS#8 service-account keys. The first signs tokens; all verify.
//! - `retired`: digests, not PEM; see [`retired`].
//!
//! PKCS#8 names the algorithm of each key, so the files stay readable when
//! the configured key type changes.

pub mod published;
pub mod replace;
mod request;
pub mod retired;
pub mod supplied;

use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use thiserror::Error;
use v8s_crypto::alg::KeyType;
use v8s_crypto::cert::{CertError, CertificateAuthority, TrustBundle, Validity};
use v8s_crypto::key::{KeyError, KeySet, PrivateKey, PublicKey};
use v8s_crypto::random;
use v8s_crypto::secret::{self, SecretFileError};
use v8s_metrics::{GaugeVec, Group};

pub(crate) use self::request::request_der;
pub use self::request::{RequestError, certificate_expiry, inspect_request};
pub use v8s_crypto::cert::{CaPin, LeafSpec, Usage};
pub use v8s_crypto::csr::CertificateRequest;

/// Group of the administrator certificate. It carries no built-in power: the
/// bootstrap policy binds it to `cluster-admin`, so access can be withdrawn
/// by deleting that binding. `system:masters` bypasses authorization and can
/// only be revoked by replacing the authority, so no credential for it is
/// ever issued.
pub const ADMIN_GROUP: &str = "vibernetes:cluster-admins";
pub const ADMIN_USER: &str = "vibernetes-admin";
/// Common name of the certificate the server presents to aggregated API servers.
pub const FRONT_PROXY_CLIENT: &str = "front-proxy-client";
/// User name of the API server towards kubelets; bound to `system:kubelet-api-admin`.
pub const KUBELET_CLIENT: &str = "system:kube-apiserver";

const CA_LIFETIME: Duration = Duration::from_secs(10 * 365 * 86400);
/// Lifetime of the certificates the server issues to itself.
pub const LEAF_LIFETIME: Duration = Duration::from_secs(90 * 86400);
/// Certificates are valid from slightly in the past to tolerate clock skew.
const BACKDATE: i64 = 300;

const SERVER_CA: (&str, &str) = ("server-ca", "vibernetes-server-ca");
const KUBELET_CA: (&str, &str) = ("kubelet-ca", "vibernetes-kubelet-ca");
const CLIENT_CA: (&str, &str) = ("client-ca", "vibernetes-client-ca");
/// What a directory made before the authority was split in two holds.
const SINGLE_AUTHORITY: [&str; 2] = ["ca.key", "ca.crt"];
const FRONT_PROXY_CA: (&str, &str) = ("front-proxy-ca", "vibernetes-front-proxy-ca");
const SERVICE_ACCOUNT_KEYS: &str = "sa.key";

#[derive(Debug, Error)]
pub enum PkiError {
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("{0} is accessible by group or others; keys and secrets must be owner-only")]
    InsecurePermissions(PathBuf),
    #[error(transparent)]
    SecretFile(SecretFileError),
    #[error(
        "{0}: what it holds was retired when the keys of this control plane were made anew, \
         and whoever has a server from before has it too: replace the file, here and on every \
         other host that has it"
    )]
    Retired(PathBuf),
    #[error(
        "{0} exists but its counterpart is missing; refusing to replace a certificate authority"
    )]
    Incomplete(PathBuf),
    #[error("{path}: {reason}")]
    Invalid { path: PathBuf, reason: &'static str },
    #[error(
        "{0} is of a layout with one authority for serving and client certificates, which \
         this version does not read: set the cluster up anew"
    )]
    SingleAuthority(PathBuf),
    #[error("{path}: {source}")]
    Key { path: PathBuf, source: KeyError },
    #[error(transparent)]
    Certificate(#[from] CertError),
    #[error("key generation failed: {0}")]
    Generate(#[from] KeyError),
    #[error("certificate authority has expired")]
    AuthorityExpired,
    #[error("{0} holds a successor that is not active yet: activate it first")]
    SuccessorWaits(PathBuf),
    #[error("{0} does not exist: no successor was prepared")]
    NoSuccessor(PathBuf),
    #[error("system random generator failed")]
    Random,
}

#[derive(Debug, Clone)]
pub struct PkiConfig {
    /// Directory for the authority keys; created owner-only.
    pub dir: PathBuf,
    /// Type of every key generated from now on. Existing keys keep theirs.
    pub key_type: KeyType,
    pub cluster_domain: String,
    /// Cluster IP of the `kubernetes` Service.
    pub service_ip: IpAddr,
    /// Further names and addresses clients use to reach the server.
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<IpAddr>,
}

static AUTHORITY_EXPIRY: GaugeVec<1> = GaugeVec::new(
    "vibernetes_certificate_authority_expiration_seconds",
    "Seconds until the certificate of a certificate authority of this server expires.",
    ["authority"],
    4,
    (),
);

/// What a metrics endpoint exposes of the PKI.
pub static METRICS: Group = Group(&[&AUTHORITY_EXPIRY]);

/// Client identity of a node agent, as the Node authorizer expects it;
/// `node_user` is `system:node:<name>`.
pub fn node_client(node_user: &str) -> LeafSpec<'_> {
    client(node_user, Some("system:nodes"))
}

/// Serving certificate of a node agent's kubelet API.
pub fn node_serving<'a>(
    node_user: &'a str,
    dns_names: &'a [String],
    ip_addresses: &'a [IpAddr],
) -> LeafSpec<'a> {
    LeafSpec {
        common_name: node_user,
        organization: Some("system:nodes"),
        usage: Usage::Server,
        dns_names,
        ip_addresses,
    }
}

fn client<'a>(common_name: &'a str, organization: Option<&'a str>) -> LeafSpec<'a> {
    LeafSpec {
        common_name,
        organization,
        usage: Usage::Client,
        dns_names: &[],
        ip_addresses: &[],
    }
}

/// A certificate with the private key generated for it.
pub struct Identity {
    pub certificate: CertificateDer<'static>,
    pub private_key: PrivateKey,
}

impl Identity {
    pub fn certificate_pem(&self) -> String {
        pem_encode("CERTIFICATE", &self.certificate)
    }

    pub fn private_key_pem(&self) -> String {
        private_key_pem(&self.private_key)
    }
}

/// An issuing authority together with everything trusted in its role.
pub struct Authority {
    issuer: CertificateAuthority,
    trust: TrustBundle,
}

impl Authority {
    fn load_or_create(
        dir: &Path,
        (stem, common_name): (&str, &str),
        key_type: KeyType,
        now: SystemTime,
    ) -> Result<Self, PkiError> {
        let cert_path = dir.join(format!("{stem}.crt"));
        let key_path = dir.join(format!("{stem}.key"));
        match (read_private(&key_path)?, read_private(&cert_path)?) {
            (None, None) => {
                let window = Validity {
                    not_before: unix(now) - BACKDATE,
                    not_after: expiry(now, CA_LIFETIME),
                };
                let (issuer, key) = CertificateAuthority::generate(key_type, common_name, window)?;
                write_private(&key_path, private_key_pem(&key).as_bytes())?;
                write_private(
                    &cert_path,
                    pem_encode("CERTIFICATE", issuer.certificate()).as_bytes(),
                )?;
                let trust = TrustBundle::new([issuer.certificate().clone()])?;
                Ok(Self { issuer, trust })
            }
            (Some(_), None) => Err(PkiError::Incomplete(key_path)),
            (None, Some(_)) => Err(PkiError::Incomplete(cert_path)),
            (Some(key_pem), Some(cert_pem)) => {
                Self::read((&key_path, &key_pem), (&cert_path, &cert_pem), now)
                    .map(|(authority, _)| authority)
            }
        }
    }

    /// The authority a PEM key and the certificates beside it make, and its key.
    fn read(
        (key_path, key_pem): (&Path, &[u8]),
        (cert_path, cert_pem): (&Path, &[u8]),
        now: SystemTime,
    ) -> Result<(Self, PrivateKey), PkiError> {
        let invalid = |path: &Path, reason| PkiError::Invalid {
            path: path.into(),
            reason,
        };
        let mut keys = read_keys(key_path, key_pem)?;
        if keys.len() != 1 {
            return Err(invalid(key_path, "expected exactly one private key"));
        }
        let key = keys.remove(0);
        let certificates = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid(cert_path, "not PEM certificates"))?;
        let mut issuer = None;
        for certificate in &certificates {
            match CertificateAuthority::new(certificate.clone(), &key) {
                Ok(authority) => {
                    issuer = Some(authority);
                    break;
                }
                Err(CertError::KeyMismatch) => {}
                Err(e) => return Err(e.into()),
            }
        }
        let issuer = issuer
            .ok_or_else(|| invalid(cert_path, "no certificate belongs to the private key"))?;
        if issuer.not_after() <= unix(now) {
            return Err(PkiError::AuthorityExpired);
        }
        // The issuing authority comes first, so that who reads the bundle knows
        // which one new certificates chain to.
        let issuing = issuer.certificate().clone();
        let others = certificates.into_iter().filter(|c| *c != issuing);
        let trust = TrustBundle::new(std::iter::once(issuing.clone()).chain(others))?;
        Ok((Self { issuer, trust }, key))
    }

    /// How long the issuing authority's certificate is still valid; zero once it is not.
    pub fn remaining(&self, now: SystemTime) -> Duration {
        let seconds = self.issuer.not_after().saturating_sub(unix(now));
        Duration::from_secs(u64::try_from(seconds).unwrap_or(0))
    }

    /// The certificate of the issuing authority.
    pub fn certificate(&self) -> &CertificateDer<'static> {
        self.issuer.certificate()
    }

    /// Every authority certificate trusted in this role.
    pub fn trust(&self) -> &TrustBundle {
        &self.trust
    }

    /// The trust bundle as concatenated PEM, as clients configure it.
    pub fn trust_pem(&self) -> String {
        self.trust
            .certificates()
            .iter()
            .map(|c| pem_encode("CERTIFICATE", c))
            .collect()
    }

    /// Issues a certificate for a key held by someone else, valid for
    /// `lifetime` from `now` and never beyond the authority itself.
    pub fn issue(
        &self,
        spec: &LeafSpec<'_>,
        public_key: &PublicKey,
        lifetime: Duration,
        now: SystemTime,
    ) -> Result<CertificateDer<'static>, PkiError> {
        if unix(now) >= self.issuer.not_after() {
            return Err(PkiError::AuthorityExpired);
        }
        let window = Validity {
            not_before: unix(now) - BACKDATE,
            not_after: expiry(now, lifetime),
        };
        self.issuer
            .issue(spec, public_key, window)
            .map_err(|e| match e {
                CertError::AuthorityExpired => PkiError::AuthorityExpired,
                e => e.into(),
            })
    }

    /// Generates a key of `key_type` and issues a certificate for it.
    pub fn issue_with_key(
        &self,
        spec: &LeafSpec<'_>,
        key_type: KeyType,
        lifetime: Duration,
        now: SystemTime,
    ) -> Result<Identity, PkiError> {
        let private_key = PrivateKey::generate(key_type)?;
        let certificate = self.issue(spec, private_key.public_key(), lifetime, now)?;
        Ok(Identity {
            certificate,
            private_key,
        })
    }
}

pub struct Pki {
    config: PkiConfig,
    server_ca: Authority,
    kubelet_ca: Authority,
    client_ca: Authority,
    front_proxy_ca: Authority,
    service_account_keys: Vec<Arc<PrivateKey>>,
}

impl Pki {
    /// Loads the authorities from `config.dir`, creating whatever a first start lacks.
    pub fn load_or_create(config: PkiConfig, now: SystemTime) -> Result<Self, PkiError> {
        ensure_private_dir(&config.dir)?;
        for file in SINGLE_AUTHORITY {
            let path = config.dir.join(file);
            if path.try_exists().map_err(io_error(&path))? {
                return Err(PkiError::SingleAuthority(path));
            }
        }
        let kubelet_ca = Authority::load_or_create(&config.dir, KUBELET_CA, config.key_type, now)?;
        let server_ca = Authority::load_or_create(&config.dir, SERVER_CA, config.key_type, now)?;
        let client_ca = Authority::load_or_create(&config.dir, CLIENT_CA, config.key_type, now)?;
        let front_proxy_ca =
            Authority::load_or_create(&config.dir, FRONT_PROXY_CA, config.key_type, now)?;
        let sa_path = config.dir.join(SERVICE_ACCOUNT_KEYS);
        let service_account_keys = match read_private(&sa_path)? {
            Some(pem) => {
                let keys = read_keys(&sa_path, &pem)?;
                if keys.is_empty() {
                    return Err(PkiError::Invalid {
                        path: sa_path,
                        reason: "no private key",
                    });
                }
                keys.into_iter().map(Arc::new).collect()
            }
            None => {
                let key = PrivateKey::generate(config.key_type)?;
                write_private(&sa_path, private_key_pem(&key).as_bytes())?;
                vec![Arc::new(key)]
            }
        };
        Ok(Self {
            config,
            server_ca,
            kubelet_ca,
            client_ca,
            front_proxy_ca,
            service_account_keys,
        })
    }

    /// Signs the serving certificate of the API server; what clients verify it with.
    pub fn server_ca(&self) -> &Authority {
        &self.server_ca
    }

    /// Signs the serving certificates of the nodes; what a kubelet is verified with.
    pub fn kubelet_ca(&self) -> &Authority {
        &self.kubelet_ca
    }

    /// Signs client certificates; what a server verifies a client with.
    pub fn client_ca(&self) -> &Authority {
        &self.client_ca
    }

    /// Signs only the identity the server uses towards aggregated API servers.
    pub fn front_proxy_ca(&self) -> &Authority {
        &self.front_proxy_ca
    }

    /// The key that signs service-account tokens.
    pub fn service_account_signing_key(&self) -> Arc<PrivateKey> {
        self.service_account_keys[0].clone()
    }

    /// Every key whose service-account tokens are accepted and published.
    pub fn service_account_keys(&self) -> KeySet {
        KeySet::new(
            self.service_account_keys
                .iter()
                .map(|key| key.public_key().clone()),
        )
    }

    pub fn issue_serving(&self, now: SystemTime) -> Result<Identity, PkiError> {
        let mut dns_names = vec![
            "localhost".to_owned(),
            "kubernetes".to_owned(),
            "kubernetes.default".to_owned(),
            "kubernetes.default.svc".to_owned(),
            format!("kubernetes.default.svc.{}", self.config.cluster_domain),
        ];
        let mut ip_addresses = vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            self.config.service_ip,
        ];
        for name in &self.config.dns_names {
            if !dns_names.contains(name) {
                dns_names.push(name.clone());
            }
        }
        for ip in &self.config.ip_addresses {
            if !ip_addresses.contains(ip) {
                ip_addresses.push(*ip);
            }
        }
        let spec = LeafSpec {
            common_name: "kube-apiserver",
            organization: None,
            usage: Usage::Server,
            dns_names: &dns_names,
            ip_addresses: &ip_addresses,
        };
        self.server_ca
            .issue_with_key(&spec, self.config.key_type, LEAF_LIFETIME, now)
    }

    /// The identity the server shows kubelets, which ask the server itself what
    /// that user may do on their node.
    pub fn issue_kubelet_client(&self, now: SystemTime) -> Result<Identity, PkiError> {
        let spec = client(KUBELET_CLIENT, None);
        self.client_ca
            .issue_with_key(&spec, self.config.key_type, LEAF_LIFETIME, now)
    }

    /// The serving certificate over `key` of the node this server is itself. Other nodes
    /// ask for theirs through the API.
    pub fn issue_node_serving(
        &self,
        node_name: &str,
        ip_addresses: &[IpAddr],
        key: &PublicKey,
        now: SystemTime,
    ) -> Result<CertificateDer<'static>, PkiError> {
        let user = format!("system:node:{node_name}");
        let dns_names = [node_name.to_owned()];
        let spec = node_serving(&user, &dns_names, ip_addresses);
        self.kubelet_ca.issue(&spec, key, LEAF_LIFETIME, now)
    }

    /// Records how long each authority is still valid and returns the shortest time with
    /// the authority's name. Authorities are not renewed by the server: replacing one is
    /// the operator's rotation.
    pub fn observe_authorities(&self, now: SystemTime) -> (&'static str, Duration) {
        let authorities = [
            ("server", self.server_ca.remaining(now)),
            ("kubelet", self.kubelet_ca.remaining(now)),
            ("client", self.client_ca.remaining(now)),
            ("front-proxy", self.front_proxy_ca.remaining(now)),
        ];
        for (name, remaining) in authorities {
            AUTHORITY_EXPIRY.with(&[name]).set(remaining.as_secs_f64());
        }
        let mut soonest = authorities[0];
        for authority in authorities {
            if authority.1 < soonest.1 {
                soonest = authority;
            }
        }
        soonest
    }

    pub fn issue_front_proxy_client(&self, now: SystemTime) -> Result<Identity, PkiError> {
        let spec = client(FRONT_PROXY_CLIENT, None);
        self.front_proxy_ca
            .issue_with_key(&spec, self.config.key_type, LEAF_LIFETIME, now)
    }

    /// Issues an administrator certificate and wraps it in a kubeconfig for `server`
    /// (`https://host:port`). Store it with [`write_private`].
    pub fn admin_kubeconfig(&self, server: &str, now: SystemTime) -> Result<String, PkiError> {
        let spec = client(ADMIN_USER, Some(ADMIN_GROUP));
        let admin =
            self.client_ca
                .issue_with_key(&spec, self.config.key_type, LEAF_LIFETIME, now)?;
        Ok(kubeconfig(
            server,
            &self.server_ca.trust_pem(),
            &admin.certificate_pem(),
            &admin.private_key_pem(),
        ))
    }
}

/// Renders a kubeconfig with one cluster, one user and one context.
pub fn kubeconfig(server: &str, ca_pem: &str, cert_pem: &str, key_pem: &str) -> String {
    // A JSON string is a valid YAML double-quoted scalar.
    let server = serde_json::Value::from(server);
    let b64 = |pem: &str| STANDARD.encode(pem);
    format!(
        "apiVersion: v1\n\
         kind: Config\n\
         clusters:\n\
         - name: vibernetes\n  \
           cluster:\n    \
             server: {server}\n    \
             certificate-authority-data: {}\n\
         users:\n\
         - name: admin\n  \
           user:\n    \
             client-certificate-data: {}\n    \
             client-key-data: {}\n\
         contexts:\n\
         - name: vibernetes\n  \
           context:\n    \
             cluster: vibernetes\n    \
             user: admin\n\
         current-context: vibernetes\n",
        b64(ca_pem),
        b64(cert_pem),
        b64(key_pem),
    )
}

pub fn pem_encode(label: &str, der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let mut pem = String::with_capacity(body.len() + body.len() / 64 + 64);
    pem.push_str("-----BEGIN ");
    pem.push_str(label);
    pem.push_str("-----\n");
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

pub fn private_key_pem(key: &PrivateKey) -> String {
    pem_encode("PRIVATE KEY", key.pkcs8().secret_pkcs8_der())
}

fn read_keys(path: &Path, pem: &[u8]) -> Result<Vec<PrivateKey>, PkiError> {
    PrivatePkcs8KeyDer::pem_slice_iter(pem)
        .map(|der| {
            let der = der.map_err(|_| PkiError::Invalid {
                path: path.into(),
                reason: "not PKCS#8 PEM private keys",
            })?;
            PrivateKey::from_pkcs8(der.secret_pkcs8_der()).map_err(|source| PkiError::Key {
                path: path.into(),
                source,
            })
        })
        .collect()
}

fn unix(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

fn expiry(now: SystemTime, lifetime: Duration) -> i64 {
    unix(now).saturating_add(i64::try_from(lifetime.as_secs()).unwrap_or(i64::MAX))
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> PkiError + '_ {
    move |source| PkiError::Io {
        path: path.into(),
        source,
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), PkiError> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(io_error(dir))?;
    let mode = fs::metadata(dir)
        .map_err(io_error(dir))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(PkiError::InsecurePermissions(dir.into()));
    }
    Ok(())
}

/// Reads an owner-only file of root or of the user this runs as; `None` when it does not
/// exist.
///
/// # Errors
/// When it cannot be read, or is not such a file.
pub fn read_private(path: &Path) -> Result<Option<Vec<u8>>, PkiError> {
    match secret::read_file(path) {
        Ok(contents) => Ok(Some(contents)),
        Err(SecretFileError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            Ok(None)
        }
        Err(SecretFileError::Io { path, source }) => Err(PkiError::Io { path, source }),
        Err(SecretFileError::Open(path)) => Err(PkiError::InsecurePermissions(path)),
        Err(error) => Err(PkiError::SecretFile(error)),
    }
}

/// Writes `contents` to `path` with mode 0600, atomically and durably:
/// readers see either the previous file or the complete new one.
pub fn write_private(path: &Path, contents: &[u8]) -> Result<(), PkiError> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let suffix: [u8; 8] = random::bytes().map_err(|_| PkiError::Random)?;
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(format!(".tmp{:016x}", u64::from_ne_bytes(suffix)));
    let tmp = dir.join(tmp_name);
    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        fs::File::open(dir)?.sync_all()
    })();
    result.map_err(|source| {
        let _ = fs::remove_file(&tmp);
        PkiError::Io {
            path: path.into(),
            source,
        }
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use v8s_crypto::cert::inspect;

    pub(crate) struct TempDir(pub PathBuf);

    impl TempDir {
        pub(crate) fn new() -> Self {
            let id: [u8; 8] = random::bytes().unwrap();
            let path = std::env::temp_dir().join(format!(
                "v8s-apiserver-test-{:016x}",
                u64::from_ne_bytes(id)
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub(crate) fn test_pki(dir: &TempDir) -> Pki {
        Pki::load_or_create(config(dir), SystemTime::now()).unwrap()
    }

    pub(crate) fn config(dir: &TempDir) -> PkiConfig {
        PkiConfig {
            dir: dir.0.join("pki"),
            key_type: KeyType::DEFAULT,
            cluster_domain: "cluster.local".into(),
            service_ip: "10.43.0.1".parse().unwrap(),
            dns_names: vec!["api.example.test".into(), "localhost".into()],
            ip_addresses: vec!["192.0.2.7".parse().unwrap()],
        }
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    const HOUR: Duration = Duration::from_secs(3600);

    #[test]
    fn first_start_creates_owner_only_files_and_restart_keeps_them() {
        let dir = TempDir::new();
        let first = test_pki(&dir);
        let pki_dir = dir.0.join("pki");
        assert_eq!(mode(&pki_dir), 0o700);
        let mut names: Vec<_> = fs::read_dir(&pki_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "client-ca.crt",
                "client-ca.key",
                "front-proxy-ca.crt",
                "front-proxy-ca.key",
                "kubelet-ca.crt",
                "kubelet-ca.key",
                "sa.key",
                "server-ca.crt",
                "server-ca.key"
            ]
        );
        for name in &names {
            assert_eq!(mode(&pki_dir.join(name)), 0o600, "{name}");
        }
        let second = test_pki(&dir);
        assert_eq!(
            first.server_ca().certificate(),
            second.server_ca().certificate()
        );
        assert_eq!(
            first.kubelet_ca().certificate(),
            second.kubelet_ca().certificate()
        );
        assert_eq!(
            first.client_ca().certificate(),
            second.client_ca().certificate()
        );
        assert_eq!(
            first.front_proxy_ca().certificate(),
            second.front_proxy_ca().certificate()
        );
        assert_eq!(first.service_account_keys(), second.service_account_keys());
        let authorities = [
            first.server_ca().certificate(),
            first.client_ca().certificate(),
            first.front_proxy_ca().certificate(),
            first.kubelet_ca().certificate(),
        ];
        for (index, authority) in authorities.iter().enumerate() {
            assert!(!authorities[index + 1..].contains(authority));
        }
        assert_eq!(
            first.service_account_signing_key().key_type(),
            KeyType::DEFAULT
        );
    }

    #[test]
    fn serving_certificate_chains_to_the_server_authority_only() {
        let dir = TempDir::new();
        let pki = test_pki(&dir);
        let now = SystemTime::now();
        let chain = [pki.issue_serving(now).unwrap().certificate];
        pki.server_ca()
            .trust()
            .verify(&chain, Usage::Server, unix(now))
            .unwrap();
        for other in [pki.kubelet_ca(), pki.client_ca(), pki.front_proxy_ca()] {
            for usage in [Usage::Server, Usage::Client] {
                assert!(other.trust().verify(&chain, usage, unix(now)).is_err());
            }
        }
        assert!(
            pki.server_ca()
                .trust()
                .verify(&chain, Usage::Client, unix(now))
                .is_err()
        );
        let info = inspect(&chain[0]).unwrap();
        assert_eq!(info.not_before, unix(now) - 300);
        assert_eq!(info.not_after, unix(now) + 90 * 86400);
    }

    #[test]
    fn the_time_an_authority_has_left_follows_the_clock() {
        let dir = TempDir::new();
        let now = SystemTime::now();
        let pki = Pki::load_or_create(config(&dir), now).unwrap();
        let day = Duration::from_secs(86400);
        let second = Duration::from_secs(1);

        let (_, new) = pki.observe_authorities(now);
        assert!(
            new <= 10 * 365 * day && new + second >= 10 * 365 * day,
            "{new:?}"
        );
        let (_, later) = pki.observe_authorities(now + 100 * day);
        let passed = new - later;
        assert!(
            passed <= 100 * day && passed + second >= 100 * day,
            "{passed:?}"
        );
        // An authority that has ended has nothing left, and the count does not wrap.
        let (_, ended) = pki.observe_authorities(now + 11 * 365 * day);
        assert_eq!(ended, Duration::ZERO);
    }

    #[test]
    fn lifetimes_are_bounded_by_the_authority() {
        let dir = TempDir::new();
        let now = SystemTime::now();
        let pki = Pki::load_or_create(config(&dir), now).unwrap();
        let ca = inspect(pki.client_ca().certificate()).unwrap();
        assert_eq!(ca.not_after, unix(now) + 10 * 365 * 86400);

        let century = Duration::from_secs(100 * 365 * 86400);
        let long = pki
            .client_ca()
            .issue_with_key(&client("someone", None), KeyType::DEFAULT, century, now)
            .unwrap();
        assert_eq!(inspect(&long.certificate).unwrap().not_after, ca.not_after);

        let after_ca = now + CA_LIFETIME + Duration::from_secs(1);
        assert!(matches!(
            pki.issue_serving(after_ca),
            Err(PkiError::AuthorityExpired)
        ));
        assert!(matches!(
            Pki::load_or_create(config(&dir), after_ca),
            Err(PkiError::AuthorityExpired)
        ));
    }

    #[test]
    fn client_certificates_chain_to_their_own_authority_only() {
        let dir = TempDir::new();
        let pki = test_pki(&dir);
        let now = SystemTime::now();
        let proxy = [pki.issue_front_proxy_client(now).unwrap().certificate];
        pki.front_proxy_ca()
            .trust()
            .verify(&proxy, Usage::Client, unix(now))
            .unwrap();
        let kubelet_client = [pki.issue_kubelet_client(now).unwrap().certificate];
        pki.client_ca()
            .trust()
            .verify(&kubelet_client, Usage::Client, unix(now))
            .unwrap();
        for other in [pki.client_ca(), pki.server_ca()] {
            assert!(
                other
                    .trust()
                    .verify(&proxy, Usage::Client, unix(now))
                    .is_err()
            );
        }
        // What the client authority signs is nothing a server is verified with.
        for usage in [Usage::Server, Usage::Client] {
            assert!(
                pki.server_ca()
                    .trust()
                    .verify(&kubelet_client, usage, unix(now))
                    .is_err()
            );
        }
        let info = inspect(&proxy[0]).unwrap();
        assert_eq!(info.common_name.as_deref(), Some(FRONT_PROXY_CLIENT));
        assert!(info.organizations.is_empty());
    }

    #[test]
    fn admin_kubeconfig_holds_a_cluster_admin_group_certificate() {
        let dir = TempDir::new();
        let pki = test_pki(&dir);
        let now = SystemTime::now();
        let text = pki.admin_kubeconfig("https://127.0.0.1:6443", now).unwrap();
        let field = |key: &str| {
            let line = text
                .lines()
                .find(|l| l.trim_start().starts_with(key))
                .unwrap();
            let value = line.split_once(": ").unwrap().1;
            STANDARD.decode(value).unwrap()
        };
        assert!(text.contains("    server: \"https://127.0.0.1:6443\"\n"));
        assert_eq!(
            field("certificate-authority-data"),
            pki.server_ca().trust_pem().as_bytes()
        );
        let cert = CertificateDer::from_pem_slice(&field("client-certificate-data")).unwrap();
        pki.client_ca()
            .trust()
            .verify(std::slice::from_ref(&cert), Usage::Client, unix(now))
            .unwrap();
        let info = inspect(&cert).unwrap();
        assert_eq!(info.common_name.as_deref(), Some(ADMIN_USER));
        assert_eq!(info.organizations, [ADMIN_GROUP]);
        let key = read_keys(Path::new("k"), &field("client-key-data"))
            .unwrap()
            .remove(0);
        // The key in the kubeconfig is the one the certificate was issued for:
        // as an authority the pair fails on its shape, not on a key mismatch.
        assert!(matches!(
            CertificateAuthority::new(cert, &key),
            Err(CertError::UnusableAuthority)
        ));
    }

    #[test]
    fn node_certificates_for_a_foreign_key() {
        let dir = TempDir::new();
        let pki = test_pki(&dir);
        let now = SystemTime::now();
        for key_type in [KeyType::EcdsaP384, KeyType::EcdsaP256, KeyType::Ed25519] {
            let node_key = PrivateKey::generate(key_type).unwrap();
            let public = PublicKey::from_spki(node_key.public_key().spki()).unwrap();

            let cert = pki
                .client_ca()
                .issue(&node_client("system:node:n1"), &public, HOUR, now)
                .unwrap();
            pki.client_ca()
                .trust()
                .verify(std::slice::from_ref(&cert), Usage::Client, unix(now))
                .unwrap();
            let info = inspect(&cert).unwrap();
            assert_eq!(info.common_name.as_deref(), Some("system:node:n1"));
            assert_eq!(info.organizations, ["system:nodes"]);

            let dns = ["n1".to_owned()];
            let ips = ["192.0.2.10".parse().unwrap()];
            let spec = node_serving("system:node:n1", &dns, &ips);
            let cert = pki.kubelet_ca().issue(&spec, &public, HOUR, now).unwrap();
            pki.kubelet_ca()
                .trust()
                .verify(&[cert], Usage::Server, unix(now))
                .unwrap();
        }
    }

    #[test]
    fn what_a_node_serves_with_does_not_pass_for_the_api_server() {
        let dir = TempDir::new();
        let pki = test_pki(&dir);
        let now = SystemTime::now();
        let ips = ["192.0.2.7".parse().unwrap()];
        let key = PrivateKey::generate(KeyType::DEFAULT).unwrap();
        let own = [pki
            .issue_node_serving("n1", &ips, key.public_key(), now)
            .unwrap()];
        pki.kubelet_ca()
            .trust()
            .verify(&own, Usage::Server, unix(now))
            .unwrap();
        for other in [pki.server_ca(), pki.client_ca(), pki.front_proxy_ca()] {
            for usage in [Usage::Server, Usage::Client] {
                assert!(other.trust().verify(&own, usage, unix(now)).is_err());
            }
        }
    }

    #[test]
    fn rotation_keeps_old_authorities_and_keys_trusted() {
        let dir = TempDir::new();
        let old = test_pki(&dir);
        let now = SystemTime::now();
        let old_leaf = [old.issue_serving(now).unwrap().certificate];
        let old_sa = old.service_account_signing_key().public_key().clone();
        let pki_dir = dir.0.join("pki");

        // Replace the server authority and the token key with Ed25519 ones,
        // keeping the old certificate and key in the files.
        let other_dir = TempDir::new();
        let new = Pki::load_or_create(
            PkiConfig {
                dir: other_dir.0.join("pki"),
                key_type: KeyType::Ed25519,
                ..config(&dir)
            },
            now,
        )
        .unwrap();
        fs::copy(
            other_dir.0.join("pki/server-ca.key"),
            pki_dir.join("server-ca.key"),
        )
        .unwrap();
        let bundle = new.server_ca().trust_pem() + &old.server_ca().trust_pem();
        write_private(&pki_dir.join("server-ca.crt"), bundle.as_bytes()).unwrap();
        let keys = private_key_pem(&new.service_account_signing_key())
            + &private_key_pem(&old.service_account_signing_key());
        write_private(&pki_dir.join("sa.key"), keys.as_bytes()).unwrap();

        let rotated = test_pki(&dir);
        assert_eq!(
            rotated.server_ca().certificate(),
            new.server_ca().certificate()
        );
        assert_eq!(rotated.server_ca().trust().certificates().len(), 2);
        // Whatever the order in the file, the issuing authority leads the bundle.
        let reordered = old.server_ca().trust_pem() + &new.server_ca().trust_pem();
        write_private(&pki_dir.join("server-ca.crt"), reordered.as_bytes()).unwrap();
        let leading = test_pki(&dir);
        assert_eq!(
            &leading.server_ca().trust().certificates()[0],
            new.server_ca().certificate()
        );
        let new_leaf = [rotated.issue_serving(now).unwrap().certificate];
        for leaf in [&old_leaf, &new_leaf] {
            rotated
                .server_ca()
                .trust()
                .verify(leaf, Usage::Server, unix(now))
                .unwrap();
        }
        assert!(
            old.server_ca()
                .trust()
                .verify(&new_leaf, Usage::Server, unix(now))
                .is_err()
        );

        assert_eq!(
            rotated.service_account_signing_key().key_type(),
            KeyType::Ed25519
        );
        let accepted = rotated.service_account_keys();
        assert_eq!(accepted.iter().count(), 2);
        assert!(accepted.iter().any(|key| *key == old_sa));
    }

    #[test]
    fn loose_permissions_and_partial_state_are_refused() {
        let dir = TempDir::new();
        test_pki(&dir);
        let pki_dir = dir.0.join("pki");
        let key = pki_dir.join("client-ca.key");
        let load = || {
            Pki::load_or_create(config(&dir), SystemTime::now())
                .err()
                .unwrap()
        };

        fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(load(), PkiError::InsecurePermissions(p) if p == key));
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();

        fs::set_permissions(&pki_dir, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(matches!(load(), PkiError::InsecurePermissions(p) if p == pki_dir));
        fs::set_permissions(&pki_dir, fs::Permissions::from_mode(0o700)).unwrap();

        // A certificate that belongs to another key.
        let other = TempDir::new();
        test_pki(&other);
        fs::copy(
            other.0.join("pki/client-ca.crt"),
            pki_dir.join("client-ca.crt"),
        )
        .unwrap();
        assert!(matches!(load(), PkiError::Invalid { reason, .. } if reason.contains("belongs")));

        fs::write(pki_dir.join("client-ca.crt"), "garbage").unwrap();
        assert!(matches!(load(), PkiError::Invalid { reason, .. } if reason.contains("belongs")));

        fs::remove_file(pki_dir.join("client-ca.crt")).unwrap();
        assert!(matches!(load(), PkiError::Incomplete(p) if p == key));

        fs::copy(
            other.0.join("pki/client-ca.crt"),
            pki_dir.join("client-ca.crt"),
        )
        .unwrap();
        fs::copy(other.0.join("pki/client-ca.key"), &key).unwrap();
        fs::write(pki_dir.join("sa.key"), "garbage").unwrap();
        assert!(matches!(
            load(),
            PkiError::Invalid {
                reason: "no private key",
                ..
            }
        ));
        let two_keys = fs::read_to_string(&key).unwrap().repeat(2);
        fs::write(&key, two_keys).unwrap();
        assert!(
            matches!(load(), PkiError::Invalid { reason, .. } if reason.contains("exactly one"))
        );
    }

    #[test]
    fn a_directory_with_a_single_authority_is_refused() {
        for file in SINGLE_AUTHORITY {
            let dir = TempDir::new();
            let pki_dir = dir.0.join("pki");
            fs::DirBuilder::new().mode(0o700).create(&pki_dir).unwrap();
            let old = pki_dir.join(file);
            fs::write(&old, "anything").unwrap();
            let refused = Pki::load_or_create(config(&dir), SystemTime::now())
                .err()
                .unwrap();
            assert!(matches!(&refused, PkiError::SingleAuthority(p) if *p == old));
            assert!(refused.to_string().contains("set the cluster up anew"));
            // Nothing was created next to it.
            assert_eq!(fs::read_dir(&pki_dir).unwrap().count(), 1);
        }
    }

    #[test]
    fn write_private_replaces_atomically_with_mode_0600() {
        let dir = TempDir::new();
        let path = dir.0.join("admin.kubeconfig");
        write_private(&path, b"one").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        write_private(&path, b"two").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        assert_eq!(mode(&path), 0o600);
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
        assert!(matches!(
            write_private(&dir.0.join("missing/x"), b""),
            Err(PkiError::Io { .. })
        ));
    }

    #[test]
    fn pem_lines_are_64_columns() {
        let pem = pem_encode("CERTIFICATE", &[7u8; 100]);
        let lines: Vec<_> = pem.lines().collect();
        assert_eq!(lines[0], "-----BEGIN CERTIFICATE-----");
        assert_eq!(lines[1].len(), 64);
        assert_eq!(lines[2].len(), 64);
        assert_eq!(lines[3].len(), 8);
        assert_eq!(lines[4], "-----END CERTIFICATE-----");
        assert_eq!(
            CertificateDer::from_pem_slice(pem.as_bytes())
                .unwrap()
                .as_ref(),
            [7u8; 100]
        );
    }
}
