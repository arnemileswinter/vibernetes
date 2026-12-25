//! Joining a cluster: from a bootstrap token to a client that holds the node's own
//! certificate.
//!
//! The server is authenticated before anything is sent to it. Its authority is known from
//! a file, or from a pin: the digest of the authority's public key, with which a first
//! handshake obtains the authority's certificate from the server itself. Without either
//! there is no join; nothing here trusts a server on first sight.

use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls_pki_types::CertificateDer;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use v8s_api::meta::validation::is_dns1123_subdomain;
use v8s_api::status::Status;
use v8s_crypto::cert::{CaPin, TrustBundle, Usage};
use v8s_crypto::secret::{self, SecretFileError};
use v8s_crypto::tls::{is_of_another_authority, pinned_client_config};

use crate::config::{
    Config, Credentials, Error, Server, Servers, Token, certificates_from_pem, read,
};
use crate::http::HttpClient;
use crate::identity::{self, Authorities, Kind, Node, Published, Rotation};
use crate::servers;

const AUTHORITY_FILE: &str = Authorities::Server.file();
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum JoinError {
    #[error(transparent)]
    Config(#[from] Error),
    #[error("{}: {reason}", path.display())]
    TokenFile { path: PathBuf, reason: &'static str },
    #[error(transparent)]
    SecretFile(#[from] SecretFileError),
    #[error(
        "the server cannot be authenticated: give the hash of the cluster's certificate \
         authority (--ca-cert-hash, or after the token in the token file) or its certificate \
         (--ca-file)"
    )]
    NoTrust,
    #[error("no API server is named")]
    NoServer,
    #[error("no valid certificate in {} and no bootstrap token to obtain one", .0.display())]
    NoCredentials(PathBuf),
    #[error("{}: must be accessible by its owner only", .0.display())]
    InsecureDirectory(PathBuf),
    #[error("{server} is not of the certificate authority whose hash was given")]
    Pin { server: String },
    #[error("cannot reach {server}: {reason}")]
    Unreachable { server: String, reason: String },
    #[error("{0}")]
    Api(#[from] Status),
    #[error("certificate signing request {name} was {state}: {message}")]
    Refused {
        name: String,
        state: String,
        message: String,
    },
    #[error("the issued certificate is not usable: {0}")]
    Issued(String),
    #[error("the cluster's published authorities are not usable: {0}")]
    Authorities(String),
}

/// The nodes a machine may join as with a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenNodes {
    Any,
    Only(Vec<String>),
}

const NODES_PREFIX: &str = "node=";

impl TokenNodes {
    /// Parses node names separated by commas, or `*` for any.
    fn parse(names: &str) -> Result<Self, &'static str> {
        if names == "*" {
            return Ok(Self::Any);
        }
        let names: Vec<String> = names.split(',').map(str::to_owned).collect();
        if names
            .iter()
            .all(|name| is_dns1123_subdomain(name).is_empty())
        {
            Ok(Self::Only(names))
        } else {
            Err("what follows node= is neither a list of node names nor *")
        }
    }

    /// The names it is limited to.
    #[must_use]
    pub fn names(&self) -> Option<&[String]> {
        match self {
            Self::Any => None,
            Self::Only(names) => Some(names),
        }
    }
}

/// As a token file says it.
impl std::fmt::Display for TokenNodes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names = self.names().map(|names| names.join(","));
        write!(f, "{NODES_PREFIX}{}", names.as_deref().unwrap_or("*"))
    }
}

/// A bootstrap token and, optionally, the pin of the authority of the cluster it is for
/// and the nodes it is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinToken {
    pub token: Token,
    pub pin: Option<CaPin>,
    pub nodes: Option<TokenNodes>,
}

impl JoinToken {
    /// Whether a word of a token file belongs to the token before it.
    #[must_use]
    pub fn is_continuation(word: &str) -> bool {
        word.starts_with(NODES_PREFIX) || word.parse::<CaPin>().is_ok()
    }

    /// Parses `<id>.<secret>`, optionally followed, after blanks or on the next line, by
    /// `sha384:<hex>` and by `node=<name>[,<name>...]` or `node=*`.
    ///
    /// # Errors
    /// The reason; never the text.
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        let mut words = text.split_ascii_whitespace();
        let token = words.next().ok_or("it is empty")?;
        let well_formed = token.split_once('.').is_some_and(|(id, secret)| {
            let lower = |part: &str| {
                part.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            };
            id.len() == 6 && secret.len() == 16 && lower(id) && lower(secret)
        });
        if !well_formed {
            return Err("a bootstrap token is [a-z0-9]{6}.[a-z0-9]{16}");
        }
        let (mut pin, mut nodes) = (None, None);
        for word in words {
            let repeated = match word.strip_prefix(NODES_PREFIX) {
                Some(names) => nodes.replace(TokenNodes::parse(names)?).is_some(),
                None => {
                    let parsed = word.parse::<CaPin>().map_err(|_| {
                        "what follows the token is neither a certificate authority hash nor \
                         node=<name>"
                    })?;
                    pin.replace(parsed).is_some()
                }
            };
            if repeated {
                return Err("the token is followed by two hashes, or by node= twice");
            }
        }
        let token = Token::new(token).map_err(|_| "not a bearer token")?;
        Ok(Self { token, pin, nodes })
    }

    /// The token's public identifier and its secret, for whoever provisions it.
    #[must_use]
    pub fn parts(&self) -> (&str, &str) {
        self.token.expose().split_once('.').unwrap_or_default()
    }

    /// Whether somebody could guess the token. Whoever accepts tokens refuses such a one.
    #[must_use]
    pub fn is_guessable(&self) -> bool {
        secret::is_guessable(self.parts().1)
    }

    /// # Errors
    /// When the file cannot be read, is not its owner's alone or is not a token; the
    /// content is not repeated.
    pub fn read(path: &Path) -> Result<Self, JoinError> {
        let text =
            String::from_utf8(secret::read_file(path)?).map_err(|_| JoinError::TokenFile {
                path: path.into(),
                reason: "not text",
            })?;
        Self::parse(&text).map_err(|reason| JoinError::TokenFile {
            path: path.into(),
            reason,
        })
    }
}

/// Everything a node needs to join, or to come back as the member it already is.
#[derive(Debug)]
pub struct Join {
    /// The servers to join through, in the order to try them. What an earlier run learned
    /// of the cluster's servers is tried after them.
    pub servers: Vec<Server>,
    pub node_name: String,
    /// Addresses the node's serving certificate is asked for.
    pub node_ips: Vec<IpAddr>,
    /// Where key, certificates and the authority's certificate are kept. Owner-only.
    pub dir: PathBuf,
    pub token: Option<JoinToken>,
    /// Where the token came from. Read again when the node needs one long after the
    /// join, since tokens are exchanged there.
    pub token_file: Option<PathBuf>,
    /// Takes precedence over the pin in the token.
    pub pin: Option<CaPin>,
    /// PEM certificates of the cluster's authority. Takes precedence over any pin.
    pub ca_file: Option<PathBuf>,
}

/// A member of the cluster: a client with the node's identity and what keeps it.
pub struct Joined {
    pub client: HttpClient,
    /// The client of the node's second identity, `system:node-network:<node>`: for the
    /// service proxy and the pod network, which read cluster-wide what the node itself
    /// may not, and write nothing but events.
    pub network_client: HttpClient,
    pub rotation: Rotation,
    /// The cluster's server authorities, as PEM, for whatever else must verify the API
    /// server.
    pub authority_file: PathBuf,
}

/// Whether `dir` holds a certificate that is valid now for the node `node_name`, which
/// then needs no token to come back.
#[must_use]
pub fn is_joined(dir: &Path, node_name: &str) -> bool {
    let node = Node {
        name: node_name.to_owned(),
        ip_addresses: Vec::new(),
    };
    let stored = identity::load(dir, Kind::Client, &node);
    matches!(stored, Ok(Some(stored)) if stored.is_valid_at(identity::now()))
}

/// Obtains the certificate of the pinned authority from the server. Only a handshake
/// takes place; no request is sent.
async fn discover(server: &Server, pin: &CaPin) -> Result<CertificateDer<'static>, JoinError> {
    let failed = |reason: String| JoinError::Unreachable {
        server: server.authority.clone(),
        reason,
    };
    let (mut config, found) = pinned_client_config(pin).map_err(Error::from)?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    let handshake = async {
        let tcp = TcpStream::connect((server.host.as_str(), server.port)).await?;
        TlsConnector::from(Arc::new(config))
            .connect(server.tls_name.clone(), tcp)
            .await
    };
    match tokio::time::timeout(DISCOVERY_TIMEOUT, handshake).await {
        Ok(Ok(_)) => {}
        Ok(Err(error)) if is_of_another_authority(&error) => {
            return Err(JoinError::Pin {
                server: server.authority.clone(),
            });
        }
        Ok(Err(error)) => return Err(failed(error.to_string())),
        Err(_) => return Err(failed("timed out".to_owned())),
    }
    found
        .certificate()
        .ok_or_else(|| failed("no certificate of the authority".to_owned()))
}

fn prepare(dir: &Path) -> Result<(), JoinError> {
    let io = |source| Error::Io {
        path: dir.into(),
        source,
    };
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(io)?;
    let mode = std::fs::metadata(dir).map_err(io)?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(JoinError::InsecureDirectory(dir.into()));
    }
    Ok(())
}

impl Join {
    /// Whom to trust as the server's authority, and whether that was just learned.
    async fn authority(&self) -> Result<Vec<CertificateDer<'static>>, JoinError> {
        if let Some(path) = &self.ca_file {
            return Ok(certificates_from_pem(&read(path)?, path)?);
        }
        let stored_path = self.dir.join(AUTHORITY_FILE);
        let stored = match std::fs::read(&stored_path) {
            Ok(pem) => certificates_from_pem(&pem, &stored_path)?,
            Err(_) => Vec::new(),
        };
        let pin = self
            .pin
            .as_ref()
            .or_else(|| self.token.as_ref().and_then(|token| token.pin.as_ref()));
        match pin {
            // What an earlier join authenticated stays authenticated, and so does what a
            // member was told since: the pin names the authority of the day it joined.
            _ if !stored.is_empty() && identity::is_member(&self.dir) => Ok(stored),
            None if !stored.is_empty() => Ok(stored),
            None => Err(JoinError::NoTrust),
            Some(pin) if stored.iter().any(|certificate| pin.matches(certificate)) => Ok(stored),
            Some(pin) => {
                let (mut others, mut silent) = (None, None);
                for server in servers::known(&self.dir, &self.servers) {
                    match discover(&server, pin).await {
                        Ok(certificate) => return Ok(vec![certificate]),
                        Err(error @ JoinError::Pin { .. }) => {
                            tracing::warn!(%error, "not joining through this server");
                            others = Some(error);
                        }
                        Err(error) => silent = Some(error),
                    }
                }
                // One that did not answer may yet be of the cluster that is looked for.
                Err(silent.or(others).unwrap_or(JoinError::NoServer))
            }
        }
    }

    /// Joins, or resumes membership: returns once the client holds a valid certificate
    /// of this node.
    ///
    /// # Errors
    /// When the server cannot be authenticated, the node has neither certificate nor
    /// token, or the cluster refuses it. Unreachable servers are retried by the caller.
    pub async fn run(self) -> Result<Joined, JoinError> {
        prepare(&self.dir)?;
        let authority = self.authority().await?;
        let authority_file = self.dir.join(AUTHORITY_FILE);
        let mut pem = String::new();
        for certificate in &authority {
            pem.push_str(&identity::pem("CERTIFICATE", certificate));
        }
        if self.ca_file.is_none()
            && std::fs::read(&authority_file).ok().as_deref() != Some(pem.as_bytes())
        {
            identity::write_private(&authority_file, pem.as_bytes())?;
        }
        let from_file = self.ca_file.is_some();
        let authority_file = self.ca_file.clone().unwrap_or(authority_file);
        let trust = TrustBundle::new(authority).map_err(Error::from)?;

        let node = Node {
            name: self.node_name,
            ip_addresses: self.node_ips,
        };
        let token = self.token.map(|token| token.token);
        let held = identity::load(&self.dir, Kind::Client, &node)?;
        let stored = held
            .clone()
            .filter(|stored| stored.is_valid_at(identity::now()));
        let credentials = match (&stored, &token) {
            (Some(stored), _) => stored.credentials(),
            (None, Some(token)) => Credentials::Token(token.clone()),
            (None, None) => return Err(JoinError::NoCredentials(self.dir)),
        };
        let named = self.servers;
        let first = named.first().cloned().ok_or(JoinError::NoServer)?;
        let known = Servers::new(servers::known(&self.dir, &named));
        let mut config = Config::new(first.clone(), trust.clone(), credentials);
        config.servers = Some(known.clone());
        let client = HttpClient::new(config)?;
        let fresh = stored.is_none();
        let current = match stored {
            Some(stored) => stored,
            None => {
                // The name belongs to the key the node joined with.
                let key = match held {
                    Some(held) => Some(held.key),
                    None => identity::key_set_aside(&self.dir)?,
                };
                let issued =
                    identity::request(&client, &self.dir, Kind::Client, &node, key).await?;
                client.set_credentials(issued.credentials());
                tracing::info!(node = node.name, "joined the cluster");
                issued
            }
        };
        // A member starts with the authorities it kept and hears of new ones while it
        // runs: its start does not hang on the cluster. Everyone else asks first.
        let kept = if fresh {
            None
        } else {
            identity::kept_authorities(&self.dir, Authorities::Client)?
        };
        let (client_trust, published) = match kept {
            Some(kept) => (kept, None),
            None => {
                // The first use of a new certificate shows whether the cluster accepts
                // it; one it does not accept is not kept, so that the next attempt asks
                // again.
                let asked = identity::authorities(&client, &self.dir, Authorities::Client)
                    .await
                    .and_then(|trust| {
                        let chain = &current.chain[..];
                        match trust.verify(chain, Usage::Client, identity::now()) {
                            Err(error) if fresh => Err(JoinError::Issued(error.to_string())),
                            _ => Ok(trust),
                        }
                    });
                let client_trust = match asked {
                    Ok(trust) => trust,
                    Err(error) if fresh => {
                        identity::set_aside(&self.dir);
                        return Err(JoinError::Issued(format!(
                            "the cluster does not accept it: {error}"
                        )));
                    }
                    Err(error) => return Err(error),
                };
                // An authority file the operator gave is the operator's to keep current.
                let server = if from_file {
                    None
                } else {
                    match identity::authorities(&client, &self.dir, Authorities::Server).await {
                        Ok(trust) => Some(trust),
                        Err(error) => {
                            tracing::warn!(%error, "the server authorities were not refreshed");
                            None
                        }
                    }
                };
                let published = Published {
                    client: client_trust.clone(),
                    server,
                };
                (client_trust, Some(published))
            }
        };
        // Asked for as the node: only a node is given the network identity of its name.
        let stored = identity::load(&self.dir, Kind::Network, &node)?
            .filter(|stored| stored.is_valid_at(identity::now()));
        let network_current = match stored {
            Some(stored) => stored,
            None => {
                let issued =
                    identity::request(&client, &self.dir, Kind::Network, &node, None).await?;
                // As with the node's own: one the cluster does not accept is not kept.
                if let Err(error) =
                    client_trust.verify(&issued.chain[..], Usage::Client, identity::now())
                {
                    identity::forget(&self.dir, Kind::Network);
                    return Err(JoinError::Issued(format!(
                        "the cluster does not accept it: {error}"
                    )));
                }
                issued
            }
        };
        let mut config = Config::new(first, trust, network_current.credentials());
        config.servers = Some(known.clone());
        let network = HttpClient::new(config)?;
        Ok(Joined {
            network_client: network.clone(),
            rotation: Rotation {
                servers: known,
                named,
                network,
                network_current,
                client_trust: tokio::sync::watch::Sender::new(client_trust),
                published: tokio::sync::watch::Sender::new(published),
                follows_server_authorities: !from_file,
                client: client.clone(),
                dir: self.dir,
                node,
                current,
                token,
                token_file: self.token_file,
                serving: tokio::sync::watch::Sender::new(None),
                renewed: tokio::sync::watch::Sender::new(()),
            },
            client,
            authority_file,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &str = "sha384:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";

    #[test]
    fn a_token_file_holds_a_token_and_maybe_a_pin() {
        let plain = JoinToken::parse("abcdef.0123456789abcdef\n").unwrap();
        assert_eq!(plain.pin, None);
        for text in [
            format!("abcdef.0123456789abcdef {PIN}"),
            format!("abcdef.0123456789abcdef\n{PIN}\n"),
            format!("  abcdef.0123456789abcdef\t\r\n  {PIN}  \n\n"),
        ] {
            let token = JoinToken::parse(&text).unwrap();
            assert_eq!(token.token, plain.token);
            assert_eq!(token.pin, Some(PIN.parse().unwrap()));
        }
        let sha256 = format!("abcdef.0123456789abcdef sha256:{}", "ab".repeat(32));
        assert!(JoinToken::parse(&sha256).unwrap().pin.is_some());
        for text in [
            "",
            "\n",
            "vibernetes-vm-test-token",
            "ABCDEF.0123456789abcdef",
            "abcde.0123456789abcdef",
            "abcdef.0123456789abcde",
            "abcdef.0123456789abcdef sha384:00",
            "abcdef.0123456789abcdef nonsense",
            &format!("abcdef.0123456789abcdef {PIN} more"),
            &format!("abcdef.0123456789abcdef {PIN} {PIN}"),
            "abcdef.0123456789abcdef node=n1 node=n2",
            "abcdef.0123456789abcdef node=",
            "abcdef.0123456789abcdef node=n1,",
            "abcdef.0123456789abcdef node=n*",
            "abcdef.0123456789abcdef node=N1",
        ] {
            let error = JoinToken::parse(text).unwrap_err();
            assert!(!error.contains("0123456789abcdef"), "{error}");
        }
    }

    #[test]
    fn a_token_file_may_name_the_nodes_it_is_for() {
        let nodes = |text: &str| {
            let token = JoinToken::parse(&format!("abcdef.0123456789abcdef {text}")).unwrap();
            token.nodes
        };
        assert_eq!(nodes(""), None);
        assert_eq!(nodes("node=*"), Some(TokenNodes::Any));
        let two = TokenNodes::Only(vec!["n1".to_owned(), "n2.example".to_owned()]);
        for text in [
            "node=n1,n2.example".to_owned(),
            format!("{PIN} node=n1,n2.example"),
            format!("node=n1,n2.example\n{PIN}"),
        ] {
            assert_eq!(nodes(&text), Some(two.clone()), "{text}");
        }
        for nodes_of in [TokenNodes::Any, two] {
            assert_eq!(nodes(&nodes_of.to_string()), Some(nodes_of));
        }
    }

    #[test]
    fn a_token_does_not_show_in_debug_output() {
        let token = JoinToken::parse("abcdef.0123456789abcdef").unwrap();
        assert!(!format!("{token:?}").contains("0123456789abcdef"));
    }
}
