//! The TLS policy of the tree: provider, protocol versions, cipher-suite
//! order and resumption. Callers add what is theirs (ALPN, certificates).
//!
//! TLS 1.3 only: every Kubernetes client is a Go program or this tree.
//! The hybrid post-quantum key exchange leads, which current Go clients
//! offer, so recorded traffic stays confidential against a later quantum
//! adversary. No resumption: no ticket keys to guard and no session cache to bound.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::server::{NoServerSessionStorage, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};

use crate::alg::KeyExchange;
use crate::cert::TrustBundle;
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
    Ok(match identity {
        Some((chain, key)) => {
            builder.with_client_auth_cert(chain, PrivateKeyDer::Pkcs8(key.pkcs8().clone_key()))?
        }
        None => builder.with_no_client_auth(),
    })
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
/// the chain nor the name of the server is checked, and no client certificate is
/// presented. Only for the API server's proxy to pods and services, whose
/// certificates no authority of the cluster issued; nothing secret may be sent
/// over such a connection on the server's own behalf.
pub fn unauthenticated_client_config() -> Result<ClientConfig, TlsError> {
    let provider = provider();
    Ok(ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyServer(provider)))
        .with_no_client_auth())
}

/// A client configuration that does not authenticate the server but may present a
/// certificate of its own. It exists only for API fields that ask for exactly this
/// (`insecureSkipTLSVerify`); nothing may default to it.
pub fn client_config_without_server_verification(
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
            client_config_without_server_verification(None).unwrap(),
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
            client_config_without_server_verification(None).unwrap(),
            server(),
        )
        .unwrap_err();
    }
}
