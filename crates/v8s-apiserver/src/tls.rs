//! TLS state of the API endpoint: the serving certificate, replaceable
//! while running, and the attribution of client certificates to the
//! authority that issued them. Protocol and algorithm policy come from
//! `v8s_crypto::tls`.

use std::path::Path;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use rustls::ServerConfig;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use thiserror::Error;
use v8s_crypto::cert::{CertError, TrustBundle, Usage, inspect, key_pin};
use v8s_crypto::secret::{self, SecretFileError};
use v8s_crypto::tls::{certified_key, server_config};

use crate::pki::Identity;

#[derive(Debug, Error)]
pub enum TlsError {
    #[error(transparent)]
    Policy(#[from] v8s_crypto::tls::TlsError),
    #[error("certificate: {0}")]
    Certificate(#[from] CertError),
    #[error(transparent)]
    File(#[from] SecretFileError),
    #[error("{0} holds no certificate, or something that is none")]
    NoAuthorities(String),
}

/// The authorities of a PEM bundle of further client authorities. Each certificate in it
/// is one by itself, also an intermediate whose issuer is not there.
pub fn client_authorities(path: &Path) -> Result<TrustBundle, TlsError> {
    let pem = secret::read_trusted(path)?;
    let certificates = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .ok()
        .filter(|certificates| !certificates.is_empty())
        .ok_or_else(|| TlsError::NoAuthorities(path.display().to_string()))?;
    Ok(TrustBundle::new(certificates)?)
}

/// The authority a verified client certificate chains to. They are never
/// interchangeable: only cluster CA certificates name any user, only front-proxy
/// CA certificates may vouch for identity headers, and those of a further authority
/// name users outside the names the cluster keeps for itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuthority {
    Cluster,
    FrontProxy,
    Further,
}

/// A client certificate that passed chain verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCertificate {
    pub authority: ClientAuthority,
    pub common_name: Option<String>,
    pub organizations: Vec<String>,
    /// Values of the subject's UID attribute.
    pub uids: Vec<String>,
    /// SHA-256 of the certificate.
    pub fingerprint: [u8; 32],
    /// SHA-384 of the public key.
    pub key_pin: [u8; 48],
    /// Expiry in seconds since the Unix epoch; connections outlive handshakes.
    pub not_after: i64,
}

impl PeerCertificate {
    pub fn is_expired(&self, now: SystemTime) -> bool {
        unix(now) > self.not_after
    }
}

fn unix(time: SystemTime) -> i64 {
    let seconds = time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    i64::try_from(seconds).unwrap_or(i64::MAX)
}

#[derive(Debug)]
struct ServingCertificate(RwLock<Arc<CertifiedKey>>);

impl ServingCertificate {
    /// The chain ends with the cluster's server authorities: a joining node that knows
    /// only the pin of an authority's key takes the certificate from here.
    fn certified(
        identity: &Identity,
        authorities: &TrustBundle,
    ) -> Result<Arc<CertifiedKey>, TlsError> {
        let mut chain = vec![identity.certificate.clone()];
        chain.extend(authorities.certificates().iter().cloned());
        Ok(Arc::new(certified_key(chain, &identity.private_key)?))
    }
}

impl ResolvesServerCert for ServingCertificate {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(
            self.0
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
    }
}

pub struct Tls {
    config: Arc<ServerConfig>,
    serving: Arc<ServingCertificate>,
    /// The authorities of what is served, shown with it.
    authorities: TrustBundle,
    cluster: TrustBundle,
    front_proxy: TrustBundle,
    further: TrustBundle,
}

impl Tls {
    /// `authorities` signed `serving`. `cluster`, `front_proxy` and `further` are the
    /// authorities whose client certificates are accepted; a client may also present none.
    pub fn new(
        serving: &Identity,
        authorities: &TrustBundle,
        cluster: &TrustBundle,
        front_proxy: &TrustBundle,
        further: &TrustBundle,
    ) -> Result<Self, TlsError> {
        let serving = Arc::new(ServingCertificate(RwLock::new(
            ServingCertificate::certified(serving, authorities)?,
        )));
        let accepted = TrustBundle::new(
            cluster
                .certificates()
                .iter()
                .chain(front_proxy.certificates())
                .chain(further.certificates())
                .cloned(),
        )?;
        let mut config = server_config(&accepted, serving.clone())?;
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Self {
            config: Arc::new(config),
            serving,
            authorities: authorities.clone(),
            cluster: cluster.clone(),
            front_proxy: front_proxy.clone(),
            further: further.clone(),
        })
    }

    pub fn config(&self) -> Arc<ServerConfig> {
        self.config.clone()
    }

    /// Replaces the serving certificate for all handshakes from now on.
    pub fn rotate(&self, serving: &Identity) -> Result<(), TlsError> {
        let certified = ServingCertificate::certified(serving, &self.authorities)?;
        *self
            .serving
            .0
            .write()
            .unwrap_or_else(PoisonError::into_inner) = certified;
        Ok(())
    }

    /// Attributes a client certificate chain, already accepted by the
    /// handshake, to the one authority it chains to: the cluster's own before any other.
    pub fn identify(
        &self,
        chain: &[CertificateDer<'_>],
        now: SystemTime,
    ) -> Result<Option<PeerCertificate>, TlsError> {
        let Some(leaf) = chain.first() else {
            return Ok(None);
        };
        let now = unix(now);
        let authority = if self.cluster.verify(chain, Usage::Client, now).is_ok() {
            ClientAuthority::Cluster
        } else if self.front_proxy.verify(chain, Usage::Client, now).is_ok() {
            ClientAuthority::FrontProxy
        } else if self.further.verify(chain, Usage::Client, now).is_ok() {
            ClientAuthority::Further
        } else {
            return Ok(None);
        };
        let info = inspect(leaf)?;
        Ok(Some(PeerCertificate {
            authority,
            common_name: info.common_name,
            organizations: info.organizations,
            uids: info.uids,
            fingerprint: info.fingerprint,
            key_pin: key_pin(leaf)?,
            not_after: info.not_after,
        }))
    }
}
