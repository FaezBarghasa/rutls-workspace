//! Cipher suite definitions.
//!
//! Provides TLS 1.2 and TLS 1.3 cipher suites backed by BoringSSL.

use crate::aead::{Aes128Gcm, Aes256Gcm, ChaCha20Poly1305};
use crate::hash::{Sha256, Sha384};
use crate::hmac::{HmacSha256, HmacSha384};
use crate::tls12;
use crate::tls13;
use rustls::crypto::CipherSuiteCommon;
use rustls::{CipherSuite, SupportedCipherSuite, Tls13CipherSuite};

/// All TLS 1.3 cipher suites
pub static TLS13_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    TLS13_AES_128_GCM_SHA256,
    TLS13_AES_256_GCM_SHA384,
    TLS13_CHACHA20_POLY1305_SHA256,
];

/// All TLS 1.2 cipher suites
#[cfg(feature = "tls12")]
pub static TLS12_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];

/// Default cipher suites (TLS 1.3 + TLS 1.2)
#[cfg(feature = "tls12")]
pub static DEFAULT_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    // TLS 1.3 (preferred)
    TLS13_AES_128_GCM_SHA256,
    TLS13_AES_256_GCM_SHA384,
    TLS13_CHACHA20_POLY1305_SHA256,
    // TLS 1.2
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];

/// Default cipher suites (TLS 1.3 only)
#[cfg(not(feature = "tls12"))]
pub static DEFAULT_CIPHER_SUITES: &[SupportedCipherSuite] = TLS13_CIPHER_SUITES;

// TLS 1.3 Cipher Suites

/// TLS 1.3 AES-128-GCM with SHA-256
pub static TLS13_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
            hash_provider: &Sha256,
        },
        hkdf_provider: &tls13::HkdfSha256,
        aead_alg: &Aes128Gcm,
        quic: None,
    });

/// TLS 1.3 AES-256-GCM with SHA-384
pub static TLS13_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
            hash_provider: &Sha384,
        },
        hkdf_provider: &tls13::HkdfSha384,
        aead_alg: &Aes256Gcm,
        quic: None,
    });

/// TLS 1.3 ChaCha20-Poly1305 with SHA-256
pub static TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            hash_provider: &Sha256,
        },
        hkdf_provider: &tls13::HkdfSha256,
        aead_alg: &ChaCha20Poly1305,
        quic: None,
    });

// TLS 1.2 Cipher Suites

/// TLS 1.2 ECDHE-ECDSA-AES128-GCM-SHA256
#[cfg(feature = "tls12")]
pub static TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&tls12::ECDHE_ECDSA_AES128_GCM_SHA256);

/// TLS 1.2 ECDHE-ECDSA-AES256-GCM-SHA384
#[cfg(feature = "tls12")]
pub static TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&tls12::ECDHE_ECDSA_AES256_GCM_SHA384);

/// TLS 1.2 ECDHE-ECDSA-CHACHA20-POLY1305
#[cfg(feature = "tls12")]
pub static TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&tls12::ECDHE_ECDSA_CHACHA20_POLY1305);

/// TLS 1.2 ECDHE-RSA-AES128-GCM-SHA256
#[cfg(feature = "tls12")]
pub static TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&tls12::ECDHE_RSA_AES128_GCM_SHA256);

/// TLS 1.2 ECDHE-RSA-AES256-GCM-SHA384
#[cfg(feature = "tls12")]
pub static TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&tls12::ECDHE_RSA_AES256_GCM_SHA384);

/// TLS 1.2 ECDHE-RSA-CHACHA20-POLY1305
#[cfg(feature = "tls12")]
pub static TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&tls12::ECDHE_RSA_CHACHA20_POLY1305);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tls13_cipher_suites() {
        assert_eq!(TLS13_CIPHER_SUITES.len(), 3);
    }

    #[test]
    #[cfg(feature = "tls12")]
    fn test_default_cipher_suites_with_tls12() {
        assert_eq!(DEFAULT_CIPHER_SUITES.len(), 9);
    }
}
