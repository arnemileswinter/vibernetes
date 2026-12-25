//! What a client needs to know: where the server is, whom to trust, and who it is.

use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use v8s_crypto::cert::TrustBundle;
use v8s_crypto::key::PrivateKey;
use v8s_crypto::secret::{self, SecretFileError};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("server URL {0:?}: {1}")]
    Server(String, &'static str),
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{}: {reason}", path.display())]
    Invalid { path: PathBuf, reason: String },
    #[error("kubeconfig: {0}")]
    Kubeconfig(String),
    #[error(transparent)]
    Certificate(#[from] v8s_crypto::cert::CertError),
    #[error(transparent)]
    Key(#[from] v8s_crypto::key::KeyError),
    #[error(transparent)]
    Tls(#[from] v8s_crypto::tls::TlsError),
    #[error(transparent)]
    SecretFile(#[from] SecretFileError),
}

/// A bearer token. It is never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Token(String);

impl Token {
    /// # Errors
    /// When the text cannot be sent in a header.
    pub fn new(token: impl Into<String>) -> Result<Self, Error> {
        let token = token.into();
        if token.is_empty() || !token.bytes().all(|b| (0x21..0x7f).contains(&b)) {
            return Err(Error::Kubeconfig("token is not a bearer token".to_owned()));
        }
        Ok(Self(token))
    }

    /// The token itself, for whoever sends it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(..)")
    }
}

/// How the client identifies itself.
#[derive(Clone)]
pub enum Credentials {
    Anonymous,
    Token(Token),
    /// Read again every minute, as tokens in files are replaced by whoever issues them.
    TokenFile(PathBuf),
    Certificate {
        chain: Vec<CertificateDer<'static>>,
        key: Arc<PrivateKey>,
    },
    /// PEM files. When they change, the client reconnects with the new certificate.
    CertificateFiles {
        certificate: PathBuf,
        key: PathBuf,
    },
}

impl Credentials {
    /// These credentials with what their files hold now in place of the files.
    ///
    /// # Errors
    /// When a file cannot be read or holds something else.
    pub fn read(&self) -> Result<Self, Error> {
        Ok(match self {
            Self::TokenFile(path) => Self::Token(read_token(path)?),
            Self::CertificateFiles { certificate, key } => Self::Certificate {
                chain: certificates_from_pem(&read(certificate)?, certificate)?,
                key: private_key_from_pem(&read_secret(key)?, key)?.into(),
            },
            Self::Anonymous | Self::Token(_) | Self::Certificate { .. } => self.clone(),
        })
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Anonymous => f.write_str("Anonymous"),
            Self::Token(_) => f.write_str("Token(..)"),
            Self::TokenFile(path) => write!(f, "TokenFile({})", path.display()),
            Self::Certificate { .. } => f.write_str("Certificate { .. }"),
            Self::CertificateFiles { certificate, .. } => {
                write!(f, "CertificateFiles({})", certificate.display())
            }
        }
    }
}

/// Receives the text of each `Warning` header of a response.
pub type WarningHook = Arc<dyn Fn(&str) + Send + Sync>;

/// The address of the API server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    pub(crate) host: String,
    pub(crate) port: u16,
    /// `host[:port]` as sent in requests.
    pub(crate) authority: String,
    /// Path prefix in front of `/api` and `/apis`, without a trailing slash.
    pub(crate) base_path: String,
    pub(crate) tls_name: ServerName<'static>,
}

impl Server {
    /// The host of the URL: a name, or an address without brackets.
    #[must_use]
    pub fn host(&self) -> &str {
        self.host.trim_start_matches('[').trim_end_matches(']')
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// The path of the URL without a trailing slash, empty for the root.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.base_path
    }

    /// The name the server's certificate has to be for.
    #[must_use]
    pub const fn tls_name(&self) -> &ServerName<'static> {
        &self.tls_name
    }

    /// Parses `https://host[:port][/prefix]`. `tls_server_name` replaces the host for
    /// certificate verification.
    ///
    /// # Errors
    /// When the URL is not an absolute HTTPS URL.
    pub fn parse(url: &str, tls_server_name: Option<&str>) -> Result<Self, Error> {
        let bad = |reason| Error::Server(url.to_owned(), reason);
        let uri: http::Uri = url.parse().map_err(|_| bad("not a URL"))?;
        if uri.scheme_str() != Some("https") {
            return Err(bad("only https is supported"));
        }
        if uri.query().is_some() {
            return Err(bad("must not have a query"));
        }
        let authority = uri.authority().ok_or_else(|| bad("no host"))?;
        if authority.as_str().contains('@') {
            return Err(bad("must not carry credentials"));
        }
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let tls_name = ServerName::try_from(tls_server_name.unwrap_or(&host).to_owned())
            .map_err(|_| bad("host is neither a DNS name nor an IP address"))?;
        Ok(Self {
            host,
            port: authority.port_u16().unwrap_or(443),
            authority: authority.as_str().to_owned(),
            base_path: uri.path().trim_end_matches('/').to_owned(),
            tls_name,
        })
    }
}

impl Server {
    /// A server known by address only, as the cluster publishes its servers.
    ///
    /// # Errors
    /// Never for an address; the signature is that of [`Server::parse`].
    pub fn at(address: SocketAddr) -> Result<Self, Error> {
        Self::parse(&format!("https://{address}"), None)
    }
}

/// The API servers of one cluster, in the order to try them. Clones share the list, so
/// the clients of a node learn of a change together.
#[derive(Debug, Clone, Default)]
pub struct Servers(Arc<Mutex<Vec<Server>>>);

impl Servers {
    #[must_use]
    pub fn new(servers: Vec<Server>) -> Self {
        Self(Arc::new(Mutex::new(servers)))
    }

    #[must_use]
    pub fn list(&self) -> Vec<Server> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Replaces the list, unless `servers` is empty. Returns whether it changed.
    pub fn set(&self, servers: Vec<Server>) -> bool {
        let mut list = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if servers.is_empty() || *list == servers {
            return false;
        }
        *list = servers;
        true
    }
}

impl fmt::Display for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "https://{}{}", self.authority, self.base_path)
    }
}

pub struct Config {
    /// The server to begin with; its path prefix is that of every server.
    pub server: Server,
    /// Every server of the cluster the client may turn to. Without it, `server` alone.
    pub servers: Option<Servers>,
    pub trust: TrustBundle,
    pub credentials: Credentials,
    /// Time allowed for one request and its response; for a watch, until the response starts.
    pub request_timeout: Duration,
    pub user_agent: String,
    /// Defaults to logging the warning.
    pub on_warning: Option<WarningHook>,
}

impl Config {
    #[must_use]
    pub fn new(server: Server, trust: TrustBundle, credentials: Credentials) -> Self {
        Self {
            server,
            servers: None,
            trust,
            credentials,
            request_timeout: Duration::from_secs(32),
            user_agent: concat!("vibernetes/", env!("CARGO_PKG_VERSION")).to_owned(),
            on_warning: None,
        }
    }
}

pub(crate) fn read(path: &Path) -> Result<Vec<u8>, Error> {
    secret::read_trusted(path).map_err(|error| match error {
        SecretFileError::Io { path, source } => Error::Io { path, source },
        error => error.into(),
    })
}

/// Reads a file that holds a secret, which is its owner's alone.
pub(crate) fn read_secret(path: &Path) -> Result<Vec<u8>, Error> {
    Ok(secret::read_file(path)?)
}

fn invalid(path: &Path, reason: &str) -> Error {
    Error::Invalid {
        path: path.into(),
        reason: reason.to_owned(),
    }
}

/// Reads the certificates of a PEM document; `origin` names it in errors.
pub fn certificates_from_pem(
    pem: &[u8],
    origin: &Path,
) -> Result<Vec<CertificateDer<'static>>, Error> {
    let certificates = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid(origin, "not PEM certificates"))?;
    if certificates.is_empty() {
        return Err(invalid(origin, "no certificate found"));
    }
    Ok(certificates)
}

/// Reads the one PKCS#8 private key of a PEM document.
pub fn private_key_from_pem(pem: &[u8], origin: &Path) -> Result<PrivateKey, Error> {
    let der = PrivatePkcs8KeyDer::from_pem_slice(pem)
        .map_err(|_| invalid(origin, "not a PEM PKCS#8 private key"))?;
    Ok(PrivateKey::from_pkcs8(der.secret_pkcs8_der())?)
}

/// Reads a file holding one token, surrounded by nothing but whitespace.
pub(crate) fn read_token(path: &Path) -> Result<Token, Error> {
    let text = String::from_utf8(read_secret(path)?).map_err(|_| invalid(path, "not text"))?;
    Token::new(text.trim()).map_err(|_| invalid(path, "does not hold a token"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_urls() {
        let server = Server::parse("https://server:6443", None).unwrap();
        assert_eq!((server.host.as_str(), server.port), ("server", 6443));
        assert_eq!(server.authority, "server:6443");
        assert_eq!(server.base_path, "");

        let server = Server::parse("https://[::1]:6443/k8s/clusters/a/", None).unwrap();
        assert_eq!((server.host.as_str(), server.port), ("::1", 6443));
        assert_eq!(server.base_path, "/k8s/clusters/a");
        assert!(matches!(server.tls_name, ServerName::IpAddress(_)));

        let server = Server::parse("https://10.0.0.1", Some("kubernetes")).unwrap();
        assert_eq!(server.port, 443);
        assert_eq!(server.tls_name, ServerName::try_from("kubernetes").unwrap());

        for url in [
            "http://server:6443",
            "server:6443",
            "https://",
            "https://user:pw@server",
            "https://server/?x=1",
        ] {
            assert!(Server::parse(url, None).is_err(), "{url}");
        }
    }

    #[test]
    fn tokens_are_not_printed_and_must_fit_a_header() {
        let token = Token::new("abcdef.0123456789abcdef").unwrap();
        assert_eq!(format!("{token:?}"), "Token(..)");
        assert!(Token::new("").is_err());
        assert!(Token::new("a b").is_err());
        assert!(Token::new("a\nb").is_err());
    }
}
