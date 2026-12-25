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
}
