//! # boring-rustls-provider
//!
//! A `rustls` `CryptoProvider` implementation backed by BoringSSL via the `boring` crate.
//!
//! This provider enables rustls to use Google's BoringSSL for all cryptographic operations,
//! which matches Google Chrome's cryptographic behavior - essential for TLS fingerprint evasion.
//!
//! ## Features
//!
//! - **boring-backend**: Use BoringSSL for crypto (requires libclang for bindgen)
//! - **ring-backend** (default): Use ring for crypto (works on most systems)
//! - **tls12**: Enable TLS 1.2 cipher suites
//! - **tls13**: Enable TLS 1.3 cipher suites
//! - **fips**: Enable FIPS-compliant mode (requires FIPS-certified BoringSSL build)
//!
//! ## Usage
//!
//! ```rust,ignore
//! use boring_rustls_provider::provider;
//! use rustls::ClientConfig;
//!
//! let provider = provider();
//! let config = ClientConfig::builder_with_provider(provider)
//!     .with_safe_default_protocol_versions()
//!     .unwrap()
//!     .with_root_certificates(root_certs)
//!     .with_no_client_auth();
//! ```

#[cfg(feature = "boring-backend")]
mod aead;
#[cfg(feature = "boring-backend")]
mod hash;
#[cfg(feature = "boring-backend")]
mod hmac;
#[cfg(feature = "boring-backend")]
mod hpke;
#[cfg(feature = "boring-backend")]
mod kx;
#[cfg(feature = "boring-backend")]
mod sign;
#[cfg(feature = "boring-backend")]
mod verify;

#[cfg(feature = "boring-backend")]
pub mod cipher;
#[cfg(feature = "boring-backend")]
pub mod tls12;
#[cfg(feature = "boring-backend")]
pub mod tls13;

use once_cell::sync::Lazy;
use rustls::crypto::CryptoProvider;
use std::sync::Arc;

/// Returns a `CryptoProvider` backed by BoringSSL (if available) or ring.
///
/// This provider includes:
/// - TLS 1.3 AEAD cipher suites (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305)
/// - TLS 1.2 cipher suites with ECDHE key exchange
/// - X25519 and P-256 key exchange groups
/// - RSA and ECDSA signature algorithms
#[cfg(feature = "boring-backend")]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: cipher::DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: kx::ALL_KX_GROUPS.to_vec(),
        signature_verification_algorithms: verify::SUPPORTED_ALGORITHMS,
        secure_random: &BoringSecureRandom,
        key_provider: &BoringKeyProvider,
    })
}

/// Returns the default ring-based CryptoProvider
#[cfg(all(not(feature = "boring-backend"), feature = "ring-backend"))]
pub fn provider() -> Arc<CryptoProvider> {
    rustls::crypto::ring::default_provider().into()
}

/// Returns a `CryptoProvider` with only TLS 1.3 cipher suites.
#[cfg(feature = "boring-backend")]
pub fn tls13_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: cipher::TLS13_CIPHER_SUITES.to_vec(),
        kx_groups: kx::ALL_KX_GROUPS.to_vec(),
        signature_verification_algorithms: verify::SUPPORTED_ALGORITHMS,
        secure_random: &BoringSecureRandom,
        key_provider: &BoringKeyProvider,
    })
}

#[cfg(all(not(feature = "boring-backend"), feature = "ring-backend"))]
pub fn tls13_provider() -> Arc<CryptoProvider> {
    let ring_provider = rustls::crypto::ring::default_provider();
    let tls13_suites: Vec<_> = ring_provider
        .cipher_suites
        .iter()
        .filter(|s| matches!(**s, rustls::SupportedCipherSuite::Tls13(_)))
        .cloned()
        .collect();

    Arc::new(CryptoProvider {
        cipher_suites: tls13_suites,
        kx_groups: ring_provider.kx_groups.clone(),
        signature_verification_algorithms: ring_provider.signature_verification_algorithms.clone(),
        secure_random: ring_provider.secure_random,
        key_provider: ring_provider.key_provider,
    })
}

/// The default provider, lazily initialized.
pub static DEFAULT_PROVIDER: Lazy<Arc<CryptoProvider>> = Lazy::new(provider);

/// Secure random number generator using BoringSSL's RAND_bytes.
#[cfg(feature = "boring-backend")]
#[derive(Debug)]
pub struct BoringSecureRandom;

#[cfg(feature = "boring-backend")]
impl rustls::crypto::SecureRandom for BoringSecureRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
        boring::rand::rand_bytes(buf).map_err(|_| rustls::crypto::GetRandomFailed)
    }
}

/// Key provider that can load private keys for signing.
#[cfg(feature = "boring-backend")]
#[derive(Debug)]
pub struct BoringKeyProvider;

#[cfg(feature = "boring-backend")]
impl rustls::crypto::KeyProvider for BoringKeyProvider {
    fn load_private_key(
        &self,
        key_der: rustls_pki_types::PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
        sign::load_private_key(key_der)
    }
}

// Re-exports for convenience
#[cfg(feature = "boring-backend")]
pub use aead::{Aes128Gcm, Aes256Gcm, ChaCha20Poly1305};
#[cfg(feature = "boring-backend")]
pub use hash::{Sha256, Sha384, Sha512};
#[cfg(feature = "boring-backend")]
pub use kx::{SECP256R1, SECP384R1, X25519};
#[cfg(feature = "boring-backend")]
pub use sign::{EcdsaSigningKey, RsaSigningKey};

/// Returns the name of the active crypto backend
pub fn backend_name() -> &'static str {
    #[cfg(feature = "boring-backend")]
    {
        "BoringSSL"
    }
    #[cfg(all(not(feature = "boring-backend"), feature = "ring-backend"))]
    {
        "ring"
    }
}
