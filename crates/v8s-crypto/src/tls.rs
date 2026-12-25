//! The TLS policy of the tree: provider, protocol versions, cipher-suite
//! order and resumption. Callers add what is theirs (ALPN, certificates).
//!
//! TLS 1.3 only: every Kubernetes client is a Go program or this tree.
//! The hybrid post-quantum key exchange leads, which current Go clients
//! offer, so recorded traffic stays confidential against a later quantum
//! adversary. No resumption: no ticket keys to guard and no session cache to bound.

use std::sync::{Arc, Mutex, PoisonError, RwLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, Resumption, WebPkiServerVerifier};
use rustls::crypto::CryptoProvider;
use rustls::server::{
    ClientHello, NoServerSessionStorage, ResolvesServerCert, WebPkiClientVerifier,
};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};

use crate::alg::KeyExchange;
use crate::cert::{CaPin, TrustBundle};
use crate::key::PrivateKey;

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("TLS configuration: {0}")]
    Config(#[from] rustls::Error),
    #[error("client certificate verifier: {0}")]
    Verifier(#[from] rustls::server::VerifierBuilderError),
}

/// The crypto provider for every rustls configuration in the tree.
pub fn provider() -> Arc<CryptoProvider> {
    crate::provider::tls()
}

/// Key exchange groups offered and accepted, most preferred first.
pub fn key_exchange_groups() -> &'static [KeyExchange] {
    crate::provider::KEY_EXCHANGE
}

fn roots(trust: &TrustBundle) -> Result<RootCertStore, rustls::Error> {
    let mut roots = RootCertStore::empty();
    for certificate in trust.certificates() {
        roots.add(certificate.clone())?;
    }
    Ok(roots)
}

/// A server configuration that requests, but does not require, a client
/// certificate chaining to `client_trust`. The server's suite order wins.
pub fn server_config(
    client_trust: &TrustBundle,
    certificate: Arc<dyn ResolvesServerCert>,
) -> Result<ServerConfig, TlsError> {
    server(client_trust, certificate, false)
}

/// A server configuration whose handshake fails unless the client presents a
/// certificate chaining to `client_trust`.
pub fn mutual_server_config(
    client_trust: &TrustBundle,
    certificate: Arc<dyn ResolvesServerCert>,
) -> Result<ServerConfig, TlsError> {
    server(client_trust, certificate, true)
}

fn server(
    client_trust: &TrustBundle,
    certificate: Arc<dyn ResolvesServerCert>,
    client_required: bool,
) -> Result<ServerConfig, TlsError> {
    let provider = provider();
    let mut verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots(client_trust)?),
        provider.clone(),
    );
    if !client_required {
        verifier = verifier.allow_unauthenticated();
    }
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier.build()?)
        .with_cert_resolver(certificate);
    config.ignore_client_order = true;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(config)
}

/// A client configuration trusting `server_trust`, optionally presenting a certificate.
pub fn client_config(
    server_trust: &TrustBundle,
    identity: Option<(Vec<CertificateDer<'static>>, &PrivateKey)>,
) -> Result<ClientConfig, TlsError> {
    let builder = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots(server_trust)?);
    let mut config = match identity {
        Some((chain, key)) => {
            builder.with_client_auth_cert(chain, PrivateKeyDer::Pkcs8(key.pkcs8().clone_key()))?
        }
        None => builder.with_no_client_auth(),
    };
    config.resumption = Resumption::disabled();
    Ok(config)
}

/// A client certificate that can be replaced while the configuration is in use; every
/// handshake presents the current one.
#[derive(Debug)]
pub struct ClientCertificate(RwLock<Arc<CertifiedKey>>);

impl ClientCertificate {
    /// # Errors
    /// When the key cannot sign.
    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        key: &PrivateKey,
    ) -> Result<Arc<Self>, TlsError> {
        let certified = Arc::new(certified_key(chain, key)?);
        Ok(Arc::new(Self(RwLock::new(certified))))
    }

    /// Presents `chain` from the next handshake on.
    ///
    /// # Errors
    /// When the key cannot sign; the previous certificate stays.
    pub fn replace(
        &self,
        chain: Vec<CertificateDer<'static>>,
        key: &PrivateKey,
    ) -> Result<(), TlsError> {
        let certified = Arc::new(certified_key(chain, key)?);
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = certified;
        Ok(())
    }

    fn current(&self) -> Arc<CertifiedKey> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl ResolvesClientCert for ClientCertificate {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _signature_schemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(self.current())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// A server certificate that can be replaced while the configuration is in use; every
/// handshake shows the current one.
#[derive(Debug)]
pub struct ServerCertificate(RwLock<Arc<CertifiedKey>>);

impl ServerCertificate {
    /// # Errors
    /// When the key cannot sign.
    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        key: &PrivateKey,
    ) -> Result<Arc<Self>, TlsError> {
        let certified = Arc::new(certified_key(chain, key)?);
        Ok(Arc::new(Self(RwLock::new(certified))))
    }

    /// Shows `chain` from the next handshake on.
    ///
    /// # Errors
    /// When the key cannot sign; the previous certificate stays.
    pub fn replace(
        &self,
        chain: Vec<CertificateDer<'static>>,
        key: &PrivateKey,
    ) -> Result<(), TlsError> {
        let certified = Arc::new(certified_key(chain, key)?);
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = certified;
        Ok(())
    }
}

impl ResolvesServerCert for ServerCertificate {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(
            self.0
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
    }
}

/// A client configuration trusting `server_trust` that presents whatever `certificate`
/// holds at the time of a handshake.
///
/// # Errors
/// When the trust bundle cannot be used.
pub fn renewable_client_config(
    server_trust: &TrustBundle,
    certificate: Arc<ClientCertificate>,
) -> Result<ClientConfig, TlsError> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots(server_trust)?)
        .with_client_cert_resolver(certificate);
    config.resumption = Resumption::disabled();
    Ok(config)
}

/// The authority a pinned handshake found.
#[derive(Debug, Clone, Default)]
pub struct PinnedAuthority(Arc<Mutex<Option<CertificateDer<'static>>>>);

impl PinnedAuthority {
    /// The certificate of the pinned authority, once a handshake has succeeded.
    pub fn certificate(&self) -> Option<CertificateDer<'static>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// Accepts a server whose chain includes a certificate with the pinned public
/// key and whose own certificate verifies under exactly that one: for the
/// name asked for, at the time of the handshake.
#[derive(Debug)]
struct PinVerifier {
    pin: CaPin,
    provider: Arc<CryptoProvider>,
    found: PinnedAuthority,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let authority = intermediates
            .iter()
            .find(|certificate| self.pin.matches(certificate))
            .ok_or(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))?
            .clone()
            .into_owned();
        let mut roots = RootCertStore::empty();
        roots.add(authority.clone())?;
        let verified =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
                .build()
                .map_err(|error| rustls::Error::General(error.to_string()))?
                .verify_server_cert(end_entity, &[], server_name, ocsp_response, now)?;
        *self.found.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(authority);
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A client configuration for the first contact with a server of which only
/// the pin of its authority is known. A handshake succeeds only with a
/// server certified by the pinned authority, and then yields the authority's
/// certificate, which the server must send along with its own.
pub fn pinned_client_config(pin: &CaPin) -> Result<(ClientConfig, PinnedAuthority), TlsError> {
    let provider = provider();
    let found = PinnedAuthority::default();
    let verifier = PinVerifier {
        pin: pin.clone(),
        provider: provider.clone(),
        found: found.clone(),
    };
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    Ok((config, found))
}

/// Whether a handshake failed because no trusted or pinned authority vouches for the
/// server, which another attempt does not change, and not for a connection that ended or
/// a certificate that is not valid at this time.
pub fn is_of_another_authority(failed: &std::io::Error) -> bool {
    let failed = failed
        .get_ref()
        .and_then(|error| error.downcast_ref::<rustls::Error>());
    matches!(
        failed,
        Some(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer
        ))
    )
}

/// Accepts every server certificate; only the handshake signature is checked.
#[derive(Debug)]
struct AnyServer(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyServer {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.0.signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, dss, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.0.signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// A client configuration that encrypts without knowing whom it talks to: neither
/// the chain nor the name of the server is checked. It may present a certificate of
/// its own. Only for what asks for exactly this and can be asked for nothing else:
/// API fields named `insecureSkipTLSVerify`, the API server's proxy to pods and
/// Services, whose certificates no authority of the cluster issued, and a server that
/// joins with a standing token, where both ends prove to hold its secret over this very
/// connection. Nothing may default to it, and nothing secret may be sent over such a
/// connection on the caller's own behalf.
pub fn insecure_client_config_without_server_verification(
    identity: Option<(Vec<CertificateDer<'static>>, &PrivateKey)>,
) -> Result<ClientConfig, TlsError> {
    let provider = provider();
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyServer(provider)));
    Ok(match identity {
        Some((chain, key)) => {
            builder.with_client_auth_cert(chain, PrivateKeyDer::Pkcs8(key.pkcs8().clone_key()))?
        }
        None => builder.with_no_client_auth(),
    })
}

/// The client configuration of HTTPS health probes and lifecycle hooks, and of nothing
/// else: it does not authenticate the server, and unlike every other configuration of
/// the tree it also speaks TLS 1.2 with any suite the library has, because a workload
/// chooses its TLS, not the cluster. A probe asks a container how it is and sends it
/// nothing worth protecting.
pub fn probe_client_config() -> Result<ClientConfig, TlsError> {
    let provider = crate::provider::permissive_tls();
    Ok(ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyServer(provider)))
        .with_no_client_auth())
}

/// Pairs a certificate chain with its key for a server certificate resolver.
pub fn certified_key(
    chain: Vec<CertificateDer<'static>>,
    key: &PrivateKey,
) -> Result<CertifiedKey, TlsError> {
    let key = PrivateKeyDer::Pkcs8(key.pkcs8().clone_key());
    Ok(CertifiedKey::new(
        chain,
        provider().key_provider.load_private_key(key)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alg::KeyType;
    use crate::cert::{CertificateAuthority, LeafSpec, Usage, Validity};

    #[test]
    fn a_pinned_handshake_needs_the_authority_and_a_certificate_it_issued() {
        const NOW: i64 = 1_800_000_000;
        let validity = Validity {
            not_before: NOW - 60,
            not_after: NOW + 3600,
        };
        let authority =
            || CertificateAuthority::generate(KeyType::DEFAULT, "ca", validity).unwrap();
        let (ca, _) = authority();
        let (rogue, _) = authority();
        let leaf = |issuer: &CertificateAuthority| {
            let key = PrivateKey::generate(KeyType::DEFAULT).unwrap();
            let names = ["server".to_owned()];
            let spec = LeafSpec {
                common_name: "kube-apiserver",
                organization: None,
                usage: Usage::Server,
                dns_names: &names,
                ip_addresses: &[],
            };
            issuer.issue(&spec, key.public_key(), validity).unwrap()
        };
        let verify = |end_entity: &CertificateDer<'static>,
                      chain: &[&CertificateDer<'static>],
                      name: &str,
                      at: i64| {
            let found = PinnedAuthority::default();
            let verifier = PinVerifier {
                pin: CaPin::of(ca.certificate()).unwrap(),
                provider: provider(),
                found: found.clone(),
            };
            let chain: Vec<_> = chain.iter().map(|c| (*c).clone()).collect();
            let result = verifier.verify_server_cert(
                end_entity,
                &chain,
                &ServerName::try_from(name).unwrap(),
                &[],
                UnixTime::since_unix_epoch(std::time::Duration::from_secs(at as u64)),
            );
            (result.is_ok(), found.certificate())
        };
        let genuine = leaf(&ca);
        let forged = leaf(&rogue);

        let (ok, found) = verify(
            &genuine,
            &[rogue.certificate(), ca.certificate()],
            "server",
            NOW,
        );
        assert!(ok);
        assert_eq!(found.as_ref(), Some(ca.certificate()));

        for (what, end_entity, chain, name, at) in [
            ("authority not presented", &genuine, vec![], "server", NOW),
            (
                "another authority",
                &forged,
                vec![rogue.certificate()],
                "server",
                NOW,
            ),
            (
                "genuine authority, foreign leaf",
                &forged,
                vec![ca.certificate(), rogue.certificate()],
                "server",
                NOW,
            ),
            (
                "another name",
                &genuine,
                vec![ca.certificate()],
                "elsewhere",
                NOW,
            ),
            (
                "expired",
                &genuine,
                vec![ca.certificate()],
                "server",
                NOW + 7200,
            ),
            (
                "the authority as the server",
                ca.certificate(),
                vec![ca.certificate()],
                "server",
                NOW,
            ),
        ] {
            let (ok, found) = verify(end_entity, &chain, name, at);
            assert!(!ok, "{what}");
            assert_eq!(found, None, "{what}");
        }
    }

    #[test]
    fn chacha20_and_the_hybrid_key_exchange_lead() {
        let provider = provider();
        let suites: Vec<_> = provider
            .cipher_suites
            .iter()
            .map(rustls::SupportedCipherSuite::suite)
            .collect();
        assert_eq!(
            suites,
            [
                rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
                rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
            ]
        );
        let groups: Vec<_> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            groups,
            [
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::X25519,
                rustls::NamedGroup::secp384r1,
            ]
        );
        assert_eq!(key_exchange_groups().len(), groups.len());
    }

    #[derive(Debug)]
    struct Serving(Arc<CertifiedKey>);

    impl ResolvesServerCert for Serving {
        fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    fn new_authority(name: &str) -> (crate::cert::CertificateAuthority, TrustBundle) {
        let validity = crate::cert::Validity {
            not_before: 0,
            not_after: i64::from(u32::MAX),
        };
        let (authority, _) = crate::cert::CertificateAuthority::generate(
            crate::alg::KeyType::DEFAULT,
            name,
            validity,
        )
        .unwrap();
        let trust = TrustBundle::new([authority.certificate().clone()]).unwrap();
        (authority, trust)
    }

    fn handshake(client: ClientConfig, server: ServerConfig) -> Result<(), rustls::Error> {
        let name = ServerName::try_from("extension.example").unwrap();
        let mut client = rustls::ClientConnection::new(Arc::new(client), name)?;
        let mut server = rustls::ServerConnection::new(Arc::new(server))?;
        while client.is_handshaking() || server.is_handshaking() {
            let mut wire = Vec::new();
            client.write_tls(&mut wire).unwrap();
            let mut unread = wire.as_slice();
            while !unread.is_empty() {
                server.read_tls(&mut unread).unwrap();
                server.process_new_packets()?;
            }
            let mut wire = Vec::new();
            server.write_tls(&mut wire).unwrap();
            let mut unread = wire.as_slice();
            while !unread.is_empty() {
                client.read_tls(&mut unread).unwrap();
                client.process_new_packets()?;
            }
        }
        Ok(())
    }

    #[test]
    fn only_the_unverified_client_accepts_a_server_of_an_unknown_authority() {
        let (authority, trust) = new_authority("serving");
        let (_, other) = new_authority("other");
        let key = PrivateKey::generate(crate::alg::KeyType::DEFAULT).unwrap();
        let spec = crate::cert::LeafSpec {
            common_name: "extension",
            organization: None,
            usage: crate::cert::Usage::Server,
            dns_names: &["extension.example".to_owned()],
            ip_addresses: &[],
        };
        let validity = crate::cert::Validity {
            not_before: 0,
            not_after: i64::from(u32::MAX),
        };
        let certificate = authority.issue(&spec, key.public_key(), validity).unwrap();
        let server = || {
            let key = certified_key(vec![certificate.clone()], &key).unwrap();
            server_config(&trust, Arc::new(Serving(Arc::new(key)))).unwrap()
        };

        handshake(client_config(&trust, None).unwrap(), server()).unwrap();
        handshake(client_config(&other, None).unwrap(), server()).unwrap_err();
        handshake(
            insecure_client_config_without_server_verification(None).unwrap(),
            server(),
        )
        .unwrap();
    }

    #[test]
    fn only_the_probe_client_talks_to_a_server_older_than_tls_1_3() {
        let (authority, _) = new_authority("stranger");
        let key = PrivateKey::generate(crate::alg::KeyType::DEFAULT).unwrap();
        let spec = crate::cert::LeafSpec {
            common_name: "workload",
            organization: None,
            usage: crate::cert::Usage::Server,
            dns_names: &[],
            ip_addresses: &[],
        };
        let validity = crate::cert::Validity {
            not_before: 0,
            not_after: i64::from(u32::MAX),
        };
        let certificate = authority.issue(&spec, key.public_key(), validity).unwrap();
        let server = || {
            let key = certified_key(vec![certificate.clone()], &key).unwrap();
            ServerConfig::builder_with_provider(crate::provider::permissive_tls())
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(Serving(Arc::new(key))))
        };
        handshake(probe_client_config().unwrap(), server()).unwrap();
        handshake(
            insecure_client_config_without_server_verification(None).unwrap(),
            server(),
        )
        .unwrap_err();
    }
}
