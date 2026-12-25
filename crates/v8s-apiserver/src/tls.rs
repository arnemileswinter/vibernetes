//! TLS state of the API endpoint: the serving certificate, replaceable
//! while running, and the attribution of client certificates to the
//! authority that issued them. Protocol and algorithm policy come from
//! `v8s_crypto::tls`.

use std::sync::{Arc, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use rustls::ServerConfig;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::CertificateDer;
use thiserror::Error;
use v8s_crypto::cert::{CertError, TrustBundle, Usage, inspect, key_pin};
use v8s_crypto::tls::{certified_key, server_config};

use crate::pki::Identity;

#[derive(Debug, Error)]
pub enum TlsError {
    #[error(transparent)]
    Policy(#[from] v8s_crypto::tls::TlsError),
    #[error("certificate: {0}")]
    Certificate(#[from] CertError),
}

/// The authority a verified client certificate chains to. The two are never
/// interchangeable: only cluster CA certificates name users, only front-proxy
/// CA certificates may vouch for identity headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuthority {
    Cluster,
    FrontProxy,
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
}

impl Tls {
    /// `authorities` signed `serving`. `cluster` and `front_proxy` are the authorities
    /// whose client certificates are accepted; a client may also present none.
    pub fn new(
        serving: &Identity,
        authorities: &TrustBundle,
        cluster: &TrustBundle,
        front_proxy: &TrustBundle,
    ) -> Result<Self, TlsError> {
        let serving = Arc::new(ServingCertificate(RwLock::new(
            ServingCertificate::certified(serving, authorities)?,
        )));
        let accepted = TrustBundle::new(
            cluster
                .certificates()
                .iter()
                .chain(front_proxy.certificates())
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
    /// handshake, to the one authority it chains to.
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
