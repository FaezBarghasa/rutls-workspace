//! # boring-rustls-provider
//!
//! A `rustls` `CryptoProvider` implementation backed by BoringSSL via the `boring` crate.
//!
//! This provider enables rustls to use Google's BoringSSL for all cryptographic operations,
//! which matches Google Chrome's cryptographic behavior - essential for TLS fingerprint evasion.
//!
//! ## Features
//!
//! - **tls12** (default): Enable TLS 1.2 cipher suites
//! - **tls13** (default): Enable TLS 1.3 cipher suites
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

mod aead;
mod hash;
mod hmac;
mod hpke;
mod kx;
mod sign;
mod verify;

pub mod cipher;
pub mod tls12;
pub mod tls13;

use once_cell::sync::Lazy;
use rustls::crypto::{CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom};
use std::sync::Arc;

/// Returns a `CryptoProvider` backed by BoringSSL.
///
/// This provider includes:
/// - TLS 1.3 AEAD cipher suites (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305)
/// - TLS 1.2 cipher suites with ECDHE key exchange
/// - X25519 and P-256 key exchange groups
/// - RSA and ECDSA signature algorithms
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: cipher::DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: kx::ALL_KX_GROUPS.to_vec(),
        signature_verification_algorithms: verify::SUPPORTED_ALGORITHMS,
        secure_random: &BoringSecureRandom,
        key_provider: &BoringKeyProvider,
    })
}

/// Returns a `CryptoProvider` with only TLS 1.3 cipher suites.
pub fn tls13_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: cipher::TLS13_CIPHER_SUITES.to_vec(),
        kx_groups: kx::ALL_KX_GROUPS.to_vec(),
        signature_verification_algorithms: verify::SUPPORTED_ALGORITHMS,
        secure_random: &BoringSecureRandom,
        key_provider: &BoringKeyProvider,
    })
}

/// The default provider, lazily initialized.
pub static DEFAULT_PROVIDER: Lazy<Arc<CryptoProvider>> = Lazy::new(provider);

/// Secure random number generator using BoringSSL's RAND_bytes.
#[derive(Debug)]
pub struct BoringSecureRandom;

impl SecureRandom for BoringSecureRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        boring::rand::rand_bytes(buf).map_err(|_| GetRandomFailed)
    }
}

/// Key provider that can load private keys for signing.
#[derive(Debug)]
pub struct BoringKeyProvider;

impl KeyProvider for BoringKeyProvider {
    fn load_private_key(
        &self,
        key_der: rustls_pki_types::PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
        sign::load_private_key(key_der)
    }
}

// Re-exports for convenience
pub use aead::{Aes128Gcm, Aes256Gcm, ChaCha20Poly1305};
pub use hash::{Sha256, Sha384, Sha512};
pub use kx::{SECP256R1, SECP384R1, X25519};
pub use sign::{EcdsaSigningKey, RsaSigningKey};
