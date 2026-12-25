//! TLS of the kubelet API: the node's serving certificate, read from files and read
//! again when they change, and the client certificate that is required or asked for.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::SystemTime;

use rustls::ServerConfig;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use thiserror::Error;
use v8s_crypto::cert::{TrustBundle, inspect};
use v8s_crypto::key::PrivateKey;
use v8s_crypto::tls::{certified_key, mutual_server_config, server_config};

use super::auth::User;

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("reading {0}: {1}")]
    Read(PathBuf, io::Error),
    #[error("{0} does not hold a PEM certificate chain")]
    Certificate(PathBuf),
    #[error("{0} does not hold a PEM PKCS#8 private key")]
    Key(PathBuf),
    #[error(transparent)]
    Policy(#[from] v8s_crypto::tls::TlsError),
}

#[derive(Debug)]
struct Loaded {
    key: Arc<CertifiedKey>,
    modified: (Option<SystemTime>, Option<SystemTime>),
}

#[derive(Debug)]
struct ServingCertificate {
    certificate: PathBuf,
    key: PathBuf,
    loaded: RwLock<Loaded>,
}

fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

fn read(path: &Path) -> Result<Vec<u8>, TlsError> {
    std::fs::read(path).map_err(|e| TlsError::Read(path.to_owned(), e))
}

fn load(certificate: &Path, key: &Path) -> Result<Loaded, TlsError> {
    let modified = (modified(certificate), modified(key));
    let chain: Vec<_> = CertificateDer::pem_slice_iter(&read(certificate)?)
        .collect::<Result<_, _>>()
        .map_err(|_| TlsError::Certificate(certificate.to_owned()))?;
    if chain.is_empty() {
        return Err(TlsError::Certificate(certificate.to_owned()));
    }
    let key_der = PrivatePkcs8KeyDer::from_pem_slice(&read(key)?)
        .map_err(|_| TlsError::Key(key.to_owned()))?;
    let private = PrivateKey::from_pkcs8(key_der.secret_pkcs8_der())
        .map_err(|_| TlsError::Key(key.to_owned()))?;
    let certified = certified_key(chain, &private)?;
    // A pair caught halfway through its replacement does not match.
    certified
        .keys_match()
        .map_err(|_| TlsError::Key(key.to_owned()))?;
    if let Some(served) = certified
        .end_entity_cert()
        .ok()
        .and_then(|c| inspect(c).ok())
    {
        crate::metrics::serving_certificate(served.not_before, served.not_after);
    }
    Ok(Loaded {
        key: Arc::new(certified),
        modified,
    })
}

impl ResolvesServerCert for ServingCertificate {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let loaded = self.loaded.read().unwrap_or_else(PoisonError::into_inner);
        Some(loaded.key.clone())
    }
}

/// The TLS side of the listener.
#[derive(Debug, Clone)]
pub struct Tls {
    config: Arc<RwLock<Arc<ServerConfig>>>,
    serving: Arc<ServingCertificate>,
    certificate_required: bool,
}

fn config(
    client_trust: &TrustBundle,
    serving: &Arc<ServingCertificate>,
    certificate_required: bool,
) -> Result<Arc<ServerConfig>, TlsError> {
    let mut config = if certificate_required {
        mutual_server_config(client_trust, serving.clone())?
    } else {
        server_config(client_trust, serving.clone())?
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

impl Tls {
    /// Serves the certificate chain and key in the two PEM files and accepts clients
    /// whose certificate chains to `client_trust`. Unless one is required, clients
    /// without a certificate get through the handshake too.
    ///
    /// # Errors
    /// When the files cannot be read or do not hold a certificate and its key.
    pub fn new(
        certificate: PathBuf,
        key: PathBuf,
        client_trust: &TrustBundle,
        certificate_required: bool,
    ) -> Result<Self, TlsError> {
        let loaded = RwLock::new(load(&certificate, &key)?);
        let serving = Arc::new(ServingCertificate {
            certificate,
            key,
            loaded,
        });
        let config = config(client_trust, &serving, certificate_required)?;
        Ok(Self {
            config: Arc::new(RwLock::new(config)),
            serving,
            certificate_required,
        })
    }

    pub(crate) fn config(&self) -> Arc<ServerConfig> {
        self.config
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Replaces the authorities whose clients are accepted, for handshakes from now on.
    ///
    /// # Errors
    /// When no configuration can be made of them; the current one stays.
    pub fn trust_clients(&self, client_trust: &TrustBundle) -> Result<(), TlsError> {
        let config = config(client_trust, &self.serving, self.certificate_required)?;
        *self.config.write().unwrap_or_else(PoisonError::into_inner) = config;
        Ok(())
    }

    /// Picks up a rotated certificate. A pair that does not load, as while the files are
    /// being replaced, leaves the current one in place.
    pub(crate) fn reload_if_changed(&self) {
        let serving = &self.serving;
        let current = (modified(&serving.certificate), modified(&serving.key));
        if serving
            .loaded
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .modified
            == current
        {
            return;
        }
        match load(&serving.certificate, &serving.key) {
            Ok(loaded) => {
                *serving
                    .loaded
                    .write()
                    .unwrap_or_else(PoisonError::into_inner) = loaded;
                tracing::info!("kubelet serving certificate reloaded");
            }
            Err(error) => tracing::warn!(%error, "kubelet serving certificate not reloaded"),
        }
    }
}

/// The subject of the certificate a client presented in a completed handshake.
pub(crate) fn peer(chain: Option<&[CertificateDer<'_>]>) -> Option<User> {
    let info = inspect(chain?.first()?).ok()?;
    Some(User {
        name: info.common_name?,
        groups: info.organizations,
        ..User::default()
    })
}
