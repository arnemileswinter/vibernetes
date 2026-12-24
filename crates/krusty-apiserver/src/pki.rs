//! Cluster PKI: the certificate authorities and the service-account signing
//! key are created on first start and kept as owner-only files. Leaf
//! certificates are never stored; they are issued anew on every start and
//! re-issued while the process runs.
//!
//! All keys are ECDSA P-256: it is what every Kubernetes client verifies
//! (Go `crypto/x509` and `crypto/tls`, JWKS consumers expecting `ES256`)
//! and it is cheap on CPUs without AES or SHA acceleration.

use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PublicKeyData, SanType, SerialNumber, SignatureAlgorithm,
};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use thiserror::Error;
use time::OffsetDateTime;

use crate::der;

/// Group of the administrator certificate. It carries no built-in power:
/// [`crate::authz::bootstrap_policy`] binds it to `cluster-admin`, so access
/// can be withdrawn by deleting that binding. `system:masters` bypasses
/// authorization and can only be revoked by replacing the CA, so no
/// credential for it is ever issued.
pub const ADMIN_GROUP: &str = "krustynetes:cluster-admins";
pub const ADMIN_USER: &str = "krustynetes-admin";
/// Common name of the certificate the server presents to aggregated API servers.
pub const FRONT_PROXY_CLIENT: &str = "front-proxy-client";

const CA_VALIDITY: Duration = Duration::from_secs(10 * 365 * 86400);
/// Lifetime of the certificates the server issues to itself.
pub const LEAF_VALIDITY: Duration = Duration::from_secs(90 * 86400);
/// Certificates are valid from slightly in the past to tolerate clock skew.
const BACKDATE: Duration = Duration::from_secs(300);

const CLUSTER_CA: (&str, &str) = ("ca", "krustynetes-ca");
const FRONT_PROXY_CA: (&str, &str) = ("front-proxy-ca", "krustynetes-front-proxy-ca");
const SERVICE_ACCOUNT_KEY: &str = "sa.key";

#[derive(Debug, Error)]
pub enum PkiError {
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("{0} is accessible by group or others; keys must be owner-only")]
    InsecurePermissions(PathBuf),
    #[error(
        "{0} exists but its counterpart is missing; refusing to replace a certificate authority"
    )]
    Incomplete(PathBuf),
    #[error("{path}: {reason}")]
    Invalid { path: PathBuf, reason: &'static str },
    #[error("certificate generation failed: {0}")]
    Generate(#[from] rcgen::Error),
    #[error("certificate parsing failed: {0}")]
    Parse(#[from] der::DerError),
    #[error("unsupported public key algorithm")]
    UnsupportedKey,
    #[error("invalid DNS name in certificate request: {0}")]
    InvalidDnsName(String),
    #[error("certificate authority has expired")]
    AuthorityExpired,
    #[error("system random generator failed")]
    Random,
}

#[derive(Debug, Clone)]
pub struct PkiConfig {
    /// Directory for the authority keys; created owner-only.
    pub dir: PathBuf,
    pub cluster_domain: String,
    /// Cluster IP of the `kubernetes` Service.
    pub service_ip: IpAddr,
    /// Further names and addresses clients use to reach the server.
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<IpAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Usage {
    Client,
    Server,
}

/// What a leaf certificate asserts.
#[derive(Debug, Clone)]
pub struct LeafSpec<'a> {
    pub common_name: &'a str,
    pub organization: Option<&'a str>,
    pub usage: Usage,
    pub dns_names: &'a [String],
    pub ip_addresses: &'a [IpAddr],
    pub validity: Duration,
}

impl<'a> LeafSpec<'a> {
    pub fn client(common_name: &'a str, organization: Option<&'a str>, validity: Duration) -> Self {
        Self {
            common_name,
            organization,
            usage: Usage::Client,
            dns_names: &[],
            ip_addresses: &[],
            validity,
        }
    }

    /// Client identity of a node agent, as the Node authorizer expects it:
    /// `node_user` is `system:node:<name>`.
    pub fn node_client(node_user: &'a str, validity: Duration) -> Self {
        Self::client(node_user, Some("system:nodes"), validity)
    }

    /// Serving certificate of a node agent's kubelet API.
    pub fn node_serving(
        node_user: &'a str,
        dns_names: &'a [String],
        ip_addresses: &'a [IpAddr],
        validity: Duration,
    ) -> Self {
        Self {
            common_name: node_user,
            organization: Some("system:nodes"),
            usage: Usage::Server,
            dns_names,
            ip_addresses,
            validity,
        }
    }
}

/// A certificate with the private key generated for it.
pub struct Identity {
    pub certificate: CertificateDer<'static>,
    pub private_key: PrivatePkcs8KeyDer<'static>,
}

impl Identity {
    pub fn certificate_pem(&self) -> String {
        pem_encode("CERTIFICATE", &self.certificate)
    }

    pub fn private_key_pem(&self) -> String {
        pem_encode("PRIVATE KEY", self.private_key.secret_pkcs8_der())
    }
}

pub struct Ca {
    certificate: CertificateDer<'static>,
    key: KeyPair,
    common_name: &'static str,
    not_after: i64,
}

impl Ca {
    fn generate(common_name: &'static str, now: SystemTime) -> Result<Self, PkiError> {
        let key = KeyPair::generate()?;
        let mut params = Self::params(common_name);
        params.serial_number = Some(random_serial()?);
        let (not_before, not_after) = validity(now, CA_VALIDITY, i64::MAX)?;
        params.not_before = not_before;
        params.not_after = not_after;
        let certificate = params.self_signed(&key)?.der().clone();
        Ok(Self {
            certificate,
            key,
            common_name,
            not_after: not_after.unix_timestamp(),
        })
    }

    fn params(common_name: &str) -> CertificateParams {
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        params
    }

    fn load_or_create(
        dir: &Path,
        (stem, common_name): (&str, &'static str),
        now: SystemTime,
    ) -> Result<Self, PkiError> {
        let cert_path = dir.join(format!("{stem}.crt"));
        let key_path = dir.join(format!("{stem}.key"));
        match (read_private(&key_path)?, read_private(&cert_path)?) {
            (None, None) => {
                let ca = Self::generate(common_name, now)?;
                write_private(
                    &key_path,
                    pem_encode("PRIVATE KEY", ca.key.serialized_der()).as_bytes(),
                )?;
                write_private(&cert_path, ca.certificate_pem().as_bytes())?;
                Ok(ca)
            }
            (Some(_), None) => Err(PkiError::Incomplete(key_path)),
            (None, Some(_)) => Err(PkiError::Incomplete(cert_path)),
            (Some(key_pem), Some(cert_pem)) => {
                let invalid = |path: &Path, reason| PkiError::Invalid {
                    path: path.into(),
                    reason,
                };
                let key_der = PrivatePkcs8KeyDer::from_pem_slice(&key_pem)
                    .map_err(|_| invalid(&key_path, "not a PKCS#8 PEM private key"))?;
                let key = KeyPair::try_from(&key_der)
                    .map_err(|_| invalid(&key_path, "unsupported private key"))?;
                let certificate = CertificateDer::from_pem_slice(&cert_pem)
                    .map_err(|_| invalid(&cert_path, "not a PEM certificate"))?;
                let info = der::parse_certificate(&certificate)?;
                if info.common_name.as_deref() != Some(common_name) {
                    return Err(invalid(&cert_path, "unexpected subject"));
                }
                if info.public_key != key.der_bytes() {
                    return Err(invalid(
                        &cert_path,
                        "certificate does not match the private key",
                    ));
                }
                if info.not_after <= unix(now) {
                    return Err(PkiError::AuthorityExpired);
                }
                Ok(Self {
                    certificate,
                    key,
                    common_name,
                    not_after: info.not_after,
                })
            }
        }
    }

    pub fn certificate(&self) -> &CertificateDer<'static> {
        &self.certificate
    }

    pub fn certificate_pem(&self) -> String {
        pem_encode("CERTIFICATE", &self.certificate)
    }

    /// Issues a certificate for a key held by someone else.
    /// `public_key` is a DER `SubjectPublicKeyInfo`.
    pub fn issue(
        &self,
        spec: &LeafSpec<'_>,
        public_key: &[u8],
        now: SystemTime,
    ) -> Result<CertificateDer<'static>, PkiError> {
        self.sign(spec, &ForeignKey::from_spki(public_key)?, now)
    }

    /// Generates a key pair and issues a certificate for it.
    pub fn issue_with_key(
        &self,
        spec: &LeafSpec<'_>,
        now: SystemTime,
    ) -> Result<Identity, PkiError> {
        let key = KeyPair::generate()?;
        let certificate = self.sign(spec, &key, now)?;
        Ok(Identity {
            certificate,
            private_key: PrivatePkcs8KeyDer::from(key.serialize_der()),
        })
    }

    fn sign(
        &self,
        spec: &LeafSpec<'_>,
        public_key: &impl PublicKeyData,
        now: SystemTime,
    ) -> Result<CertificateDer<'static>, PkiError> {
        let mut params = CertificateParams::default();
        params.serial_number = Some(random_serial()?);
        let (not_before, not_after) = validity(now, spec.validity, self.not_after)?;
        params.not_before = not_before;
        params.not_after = not_after;
        params.distinguished_name = DistinguishedName::new();
        if let Some(organization) = spec.organization {
            params
                .distinguished_name
                .push(DnType::OrganizationName, organization);
        }
        params
            .distinguished_name
            .push(DnType::CommonName, spec.common_name);
        params.is_ca = IsCa::ExplicitNoCa;
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![match spec.usage {
            Usage::Client => ExtendedKeyUsagePurpose::ClientAuth,
            Usage::Server => ExtendedKeyUsagePurpose::ServerAuth,
        }];
        for name in spec.dns_names {
            let name = name
                .as_str()
                .try_into()
                .map_err(|_| PkiError::InvalidDnsName(name.clone()))?;
            params.subject_alt_names.push(SanType::DnsName(name));
        }
        params
            .subject_alt_names
            .extend(spec.ip_addresses.iter().map(|ip| SanType::IpAddress(*ip)));
        let issuer = Issuer::new(Self::params(self.common_name), &self.key);
        Ok(params.signed_by(public_key, &issuer)?.der().clone())
    }
}

/// A subject public key received from outside, for example from a signing request.
struct ForeignKey {
    algorithm: &'static SignatureAlgorithm,
    key: Vec<u8>,
}

impl ForeignKey {
    fn from_spki(spki: &[u8]) -> Result<Self, PkiError> {
        const EC_P256: &[u8] = &[
            0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
            0xce, 0x3d, 0x03, 0x01, 0x07,
        ];
        const EC_P384: &[u8] = &[
            0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04,
            0x00, 0x22,
        ];
        const ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
        const RSA: &[u8] = &[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
        ];
        let (algorithm, key) = der::parse_spki_der(spki)?;
        let algorithm = match algorithm {
            EC_P256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            EC_P384 => &rcgen::PKCS_ECDSA_P384_SHA384,
            ED25519 => &rcgen::PKCS_ED25519,
            RSA => &rcgen::PKCS_RSA_SHA256,
            _ => return Err(PkiError::UnsupportedKey),
        };
        Ok(Self {
            algorithm,
            key: key.to_vec(),
        })
    }
}

impl PublicKeyData for ForeignKey {
    fn der_bytes(&self) -> &[u8] {
        &self.key
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.algorithm
    }
}

pub struct Pki {
    config: PkiConfig,
    cluster_ca: Ca,
    front_proxy_ca: Ca,
    service_account_key: Vec<u8>,
}

impl Pki {
    /// Loads the authorities from `config.dir`, creating whatever a first start lacks.
    pub fn load_or_create(config: PkiConfig, now: SystemTime) -> Result<Self, PkiError> {
        ensure_private_dir(&config.dir)?;
        let cluster_ca = Ca::load_or_create(&config.dir, CLUSTER_CA, now)?;
        let front_proxy_ca = Ca::load_or_create(&config.dir, FRONT_PROXY_CA, now)?;
        let sa_path = config.dir.join(SERVICE_ACCOUNT_KEY);
        let service_account_key = match read_private(&sa_path)? {
            Some(pem) => PrivatePkcs8KeyDer::from_pem_slice(&pem)
                .map_err(|_| PkiError::Invalid {
                    path: sa_path.clone(),
                    reason: "not a PKCS#8 PEM private key",
                })?
                .secret_pkcs8_der()
                .to_vec(),
            None => {
                let rng = SystemRandom::new();
                let key = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                    .map_err(|_| PkiError::Random)?;
                write_private(&sa_path, pem_encode("PRIVATE KEY", key.as_ref()).as_bytes())?;
                key.as_ref().to_vec()
            }
        };
        EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &service_account_key,
            &SystemRandom::new(),
        )
        .map_err(|_| PkiError::Invalid {
            path: sa_path,
            reason: "not an ECDSA P-256 key",
        })?;
        Ok(Self {
            config,
            cluster_ca,
            front_proxy_ca,
            service_account_key,
        })
    }

    /// Signs client certificates and the serving certificates of server and nodes.
    pub fn cluster_ca(&self) -> &Ca {
        &self.cluster_ca
    }

    /// Signs only the identity the server uses towards aggregated API servers.
    pub fn front_proxy_ca(&self) -> &Ca {
        &self.front_proxy_ca
    }

    /// PKCS#8 ECDSA P-256 key that signs service-account tokens.
    pub fn service_account_key(&self) -> &[u8] {
        &self.service_account_key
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
            validity: LEAF_VALIDITY,
        };
        self.cluster_ca.issue_with_key(&spec, now)
    }

    pub fn issue_front_proxy_client(&self, now: SystemTime) -> Result<Identity, PkiError> {
        self.front_proxy_ca.issue_with_key(
            &LeafSpec::client(FRONT_PROXY_CLIENT, None, LEAF_VALIDITY),
            now,
        )
    }

    /// Issues an administrator certificate and wraps it in a kubeconfig for `server`
    /// (`https://host:port`). Store it with [`write_private`].
    pub fn admin_kubeconfig(&self, server: &str, now: SystemTime) -> Result<String, PkiError> {
        let spec = LeafSpec::client(ADMIN_USER, Some(ADMIN_GROUP), LEAF_VALIDITY);
        let admin = self.cluster_ca.issue_with_key(&spec, now)?;
        Ok(kubeconfig(
            server,
            &self.cluster_ca.certificate_pem(),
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
         - name: krustynetes\n  \
           cluster:\n    \
             server: {server}\n    \
             certificate-authority-data: {}\n\
         users:\n\
         - name: admin\n  \
           user:\n    \
             client-certificate-data: {}\n    \
             client-key-data: {}\n\
         contexts:\n\
         - name: krustynetes\n  \
           context:\n    \
             cluster: krustynetes\n    \
             user: admin\n\
         current-context: krustynetes\n",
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

fn unix(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

/// Validity window starting just before `now`, ending no later than `limit`.
fn validity(
    now: SystemTime,
    lifetime: Duration,
    limit: i64,
) -> Result<(OffsetDateTime, OffsetDateTime), PkiError> {
    let now = unix(now);
    if now >= limit {
        return Err(PkiError::AuthorityExpired);
    }
    let lifetime = i64::try_from(lifetime.as_secs()).unwrap_or(i64::MAX);
    let not_after = now.saturating_add(lifetime).min(limit);
    let time =
        |secs| OffsetDateTime::from_unix_timestamp(secs).map_err(|_| PkiError::AuthorityExpired);
    Ok((
        time(now - BACKDATE.as_secs().cast_signed())?,
        time(not_after)?,
    ))
}

fn random_serial() -> Result<SerialNumber, PkiError> {
    let mut serial = [0u8; 16];
    SystemRandom::new()
        .fill(&mut serial)
        .map_err(|_| PkiError::Random)?;
    // Positive and without a leading zero octet.
    serial[0] = (serial[0] & 0x7f) | 0x40;
    Ok(SerialNumber::from_slice(&serial))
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

/// Reads an owner-only file; `None` when it does not exist.
fn read_private(path: &Path) -> Result<Option<Vec<u8>>, PkiError> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_error(path)(e)),
    };
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(PkiError::InsecurePermissions(path.into()));
    }
    fs::read(path).map(Some).map_err(io_error(path))
}

/// Writes `contents` to `path` with mode 0600, atomically and durably:
/// readers see either the previous file or the complete new one.
pub fn write_private(path: &Path, contents: &[u8]) -> Result<(), PkiError> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut suffix = [0u8; 8];
    SystemRandom::new()
        .fill(&mut suffix)
        .map_err(|_| PkiError::Random)?;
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
    use rustls_pki_types::{ServerName, UnixTime};
    use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};

    pub(crate) struct TempDir(pub PathBuf);

    impl TempDir {
        pub(crate) fn new() -> Self {
            let mut id = [0u8; 8];
            SystemRandom::new().fill(&mut id).unwrap();
            let path = std::env::temp_dir().join(format!(
                "krusty-apiserver-test-{:016x}",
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

    fn config(dir: &TempDir) -> PkiConfig {
        PkiConfig {
            dir: dir.0.join("pki"),
            cluster_domain: "cluster.local".into(),
            service_ip: "10.43.0.1".parse().unwrap(),
            dns_names: vec!["api.example.test".into(), "localhost".into()],
            ip_addresses: vec!["192.0.2.7".parse().unwrap()],
        }
    }

    fn verify(
        cert: &CertificateDer<'_>,
        ca: &Ca,
        usage: KeyUsage,
        at: SystemTime,
    ) -> Result<(), webpki::Error> {
        let anchor = anchor_from_trusted_cert(ca.certificate()).unwrap();
        let ee = EndEntityCert::try_from(cert)?;
        ee.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &[anchor],
            &[],
            UnixTime::since_unix_epoch(at.duration_since(UNIX_EPOCH).unwrap()),
            usage,
            None,
            None,
        )
        .map(|_| ())
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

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
                "ca.crt",
                "ca.key",
                "front-proxy-ca.crt",
                "front-proxy-ca.key",
                "sa.key"
            ]
        );
        for name in &names {
            assert_eq!(mode(&pki_dir.join(name)), 0o600, "{name}");
        }
        let second = test_pki(&dir);
        assert_eq!(
            first.cluster_ca().certificate(),
            second.cluster_ca().certificate()
        );
        assert_eq!(
            first.front_proxy_ca().certificate(),
            second.front_proxy_ca().certificate()
        );
        assert_eq!(first.service_account_key(), second.service_account_key());
        assert_ne!(
            first.cluster_ca().certificate(),
            first.front_proxy_ca().certificate()
        );
    }

    #[test]
    fn serving_certificate_chains_to_the_cluster_ca_and_names_the_service() {
        let dir = TempDir::new();
        let pki = test_pki(&dir);
        let now = SystemTime::now();
        let serving = pki.issue_serving(now).unwrap();
        verify(
            &serving.certificate,
            pki.cluster_ca(),
            KeyUsage::server_auth(),
            now,
        )
        .unwrap();
        assert!(
            verify(
                &serving.certificate,
                pki.front_proxy_ca(),
                KeyUsage::server_auth(),
                now
            )
            .is_err()
        );
        assert!(
            verify(
                &serving.certificate,
                pki.cluster_ca(),
                KeyUsage::client_auth(),
                now
            )
            .is_err()
        );
        let ee = EndEntityCert::try_from(&serving.certificate).unwrap();
        for name in [
            "localhost",
            "kubernetes",
            "kubernetes.default",
            "kubernetes.default.svc",
            "kubernetes.default.svc.cluster.local",
            "api.example.test",
            "127.0.0.1",
            "::1",
            "10.43.0.1",
            "192.0.2.7",
        ] {
            let name = ServerName::try_from(name).unwrap();
            ee.verify_is_valid_for_subject_name(&name).unwrap();
        }
        let other = ServerName::try_from("kubernetes.default.svc.other").unwrap();
        assert!(ee.verify_is_valid_for_subject_name(&other).is_err());
    }

    #[test]
    fn leaf_validity_is_short_and_bounded() {
        let dir = TempDir::new();
        let pki = test_pki(&dir);
        let now = SystemTime::now();
        let serving = pki.issue_serving(now).unwrap();
        let info = der::parse_certificate(&serving.certificate).unwrap();
        assert_eq!(info.not_before, unix(now) - 300);
        assert_eq!(info.not_after, unix(now) + 90 * 86400);
        assert!(
            verify(
                &serving.certificate,
                pki.cluster_ca(),
                KeyUsage::server_auth(),
                now + LEAF_VALIDITY + BACKDATE
            )
            .is_err()
        );

        let long = LeafSpec::client("someone", None, Duration::from_secs(100 * 365 * 86400));
        let cert = pki
            .cluster_ca()
            .issue_with_key(&long, now)
            .unwrap()
            .certificate;
        let ca = der::parse_certificate(pki.cluster_ca().certificate()).unwrap();
        assert_eq!(
            der::parse_certificate(&cert).unwrap().not_after,
            ca.not_after
        );
        assert_eq!(ca.not_after, unix(now) + 10 * 365 * 86400);

        let after_ca = now + CA_VALIDITY + Duration::from_secs(1);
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
    fn serial_numbers_differ() {
        let dir = TempDir::new();
        let pki = test_pki(&dir);
        let now = SystemTime::now();
        let a = pki.issue_front_proxy_client(now).unwrap().certificate;
        let b = pki.issue_front_proxy_client(now).unwrap().certificate;
        assert_ne!(a, b);
    }

    #[test]
    fn client_certificates_chain_to_their_own_authority_only() {
        let dir = TempDir::new();
        let pki = test_pki(&dir);
        let now = SystemTime::now();
        let proxy = pki.issue_front_proxy_client(now).unwrap().certificate;
        verify(&proxy, pki.front_proxy_ca(), KeyUsage::client_auth(), now).unwrap();
        assert!(verify(&proxy, pki.cluster_ca(), KeyUsage::client_auth(), now).is_err());
        let info = der::parse_certificate(&proxy).unwrap();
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
            pki.cluster_ca().certificate_pem().as_bytes()
        );
        let cert = CertificateDer::from_pem_slice(&field("client-certificate-data")).unwrap();
        verify(&cert, pki.cluster_ca(), KeyUsage::client_auth(), now).unwrap();
        let info = der::parse_certificate(&cert).unwrap();
        assert_eq!(info.common_name.as_deref(), Some(ADMIN_USER));
        assert_eq!(info.organizations, [ADMIN_GROUP]);
        let key = PrivatePkcs8KeyDer::from_pem_slice(&field("client-key-data")).unwrap();
        assert_eq!(
            KeyPair::try_from(&key).unwrap().der_bytes(),
            info.public_key
        );
    }

    #[test]
    fn node_certificates_for_a_foreign_key() {
        let dir = TempDir::new();
        let pki = test_pki(&dir);
        let now = SystemTime::now();
        let node_key = KeyPair::generate().unwrap();
        let spki = node_key.subject_public_key_info();
        let validity = Duration::from_secs(86400);

        let spec = LeafSpec::node_client("system:node:n1", validity);
        let client = pki.cluster_ca().issue(&spec, &spki, now).unwrap();
        verify(&client, pki.cluster_ca(), KeyUsage::client_auth(), now).unwrap();
        let info = der::parse_certificate(&client).unwrap();
        assert_eq!(info.common_name.as_deref(), Some("system:node:n1"));
        assert_eq!(info.organizations, ["system:nodes"]);
        assert_eq!(info.public_key, node_key.der_bytes());

        let dns = ["n1".to_owned()];
        let ips = ["192.0.2.10".parse().unwrap()];
        let spec = LeafSpec::node_serving("system:node:n1", &dns, &ips, validity);
        let serving = pki.cluster_ca().issue(&spec, &spki, now).unwrap();
        verify(&serving, pki.cluster_ca(), KeyUsage::server_auth(), now).unwrap();
        let ee = EndEntityCert::try_from(&serving).unwrap();
        ee.verify_is_valid_for_subject_name(&ServerName::try_from("192.0.2.10").unwrap())
            .unwrap();

        for alg in [&rcgen::PKCS_ED25519, &rcgen::PKCS_ECDSA_P384_SHA384] {
            let key = KeyPair::generate_for(alg).unwrap();
            let spec = LeafSpec::node_client("system:node:n2", validity);
            let cert = pki
                .cluster_ca()
                .issue(&spec, &key.subject_public_key_info(), now)
                .unwrap();
            verify(&cert, pki.cluster_ca(), KeyUsage::client_auth(), now).unwrap();
        }

        let spec = LeafSpec::node_client("system:node:n1", validity);
        assert!(matches!(
            pki.cluster_ca().issue(&spec, &spki[1..], now),
            Err(PkiError::Parse(_))
        ));
        let mut unknown = spki.clone();
        unknown[10] ^= 1;
        assert!(matches!(
            pki.cluster_ca().issue(&spec, &unknown, now),
            Err(PkiError::UnsupportedKey)
        ));
        let bad_dns = ["not a name\u{e9}".to_owned()];
        let spec = LeafSpec::node_serving("system:node:n1", &bad_dns, &[], validity);
        assert!(matches!(
            pki.cluster_ca().issue(&spec, &spki, now),
            Err(PkiError::InvalidDnsName(_))
        ));
    }

    #[test]
    fn loose_permissions_and_partial_state_are_refused() {
        let dir = TempDir::new();
        test_pki(&dir);
        let pki_dir = dir.0.join("pki");
        let key = pki_dir.join("ca.key");

        fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
        let err = Pki::load_or_create(config(&dir), SystemTime::now())
            .err()
            .unwrap();
        assert!(matches!(err, PkiError::InsecurePermissions(p) if p == key));
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();

        fs::set_permissions(&pki_dir, fs::Permissions::from_mode(0o750)).unwrap();
        let err = Pki::load_or_create(config(&dir), SystemTime::now())
            .err()
            .unwrap();
        assert!(matches!(err, PkiError::InsecurePermissions(p) if p == pki_dir));
        fs::set_permissions(&pki_dir, fs::Permissions::from_mode(0o700)).unwrap();

        // A certificate that belongs to another key.
        let other = TempDir::new();
        test_pki(&other);
        fs::copy(other.0.join("pki/ca.crt"), pki_dir.join("ca.crt")).unwrap();
        let err = Pki::load_or_create(config(&dir), SystemTime::now())
            .err()
            .unwrap();
        assert!(
            matches!(err, PkiError::Invalid { reason, .. } if reason.contains("does not match"))
        );

        fs::copy(
            other.0.join("pki/front-proxy-ca.crt"),
            pki_dir.join("ca.crt"),
        )
        .unwrap();
        let err = Pki::load_or_create(config(&dir), SystemTime::now())
            .err()
            .unwrap();
        assert!(matches!(
            err,
            PkiError::Invalid {
                reason: "unexpected subject",
                ..
            }
        ));

        fs::remove_file(pki_dir.join("ca.crt")).unwrap();
        let err = Pki::load_or_create(config(&dir), SystemTime::now())
            .err()
            .unwrap();
        assert!(matches!(err, PkiError::Incomplete(p) if p == key));

        fs::write(pki_dir.join("sa.key"), "garbage").unwrap();
        fs::remove_file(&key).unwrap();
        let err = Pki::load_or_create(config(&dir), SystemTime::now())
            .err()
            .unwrap();
        assert!(matches!(err, PkiError::Invalid { reason, .. } if reason.contains("PKCS#8")));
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
