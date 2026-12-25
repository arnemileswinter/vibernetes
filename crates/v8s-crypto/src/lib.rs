//! Cryptography for the whole tree behind one seam.
//!
//! This is the only crate that may depend on cryptographic primitives or a
//! TLS crypto provider. Every other crate names algorithms through the
//! identifiers in [`alg`] and never through a concrete implementation, so an
//! algorithm or provider swap stays inside this crate. One file per concern.

pub mod alg;
pub mod cert;
pub mod csr;
pub mod ct;
mod der;
pub mod digest;
pub mod issuer_key;
pub mod key;
pub mod mac;
mod provider;
pub mod random;
pub mod seal;
pub mod secret;
pub mod tls;
pub mod wireguard;
