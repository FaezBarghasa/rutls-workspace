//! Android browser fingerprint presets.
//!
//! Based on analysis of Android 11+ Chrome/WebView TLS ClientHello.

use crate::spec::{cipher_suites, signature_algorithms, versions};
use rutls_core::spec::{ClientHelloSpec, ExtensionId, GreaseStyle, NamedGroup};

/// Android 11+ Chrome/WebView TLS fingerprint
///
/// Key characteristics:
/// - Prioritizes ChaCha20-Poly1305 over AES (mobile optimization)
/// - X25519 first in supported groups
/// - Includes status_request and ec_point_formats
pub fn android_11() -> ClientHelloSpec {
    ClientHelloSpec {
        tls_vers_min: versions::TLS10,
        tls_vers_max: versions::TLS12,

        // Android prioritizes ChaCha20 for better mobile performance
        cipher_suites: vec![
            0x6A6A, // GREASE
            cipher_suites::TLS_AES_128_GCM_SHA256,
            cipher_suites::TLS_AES_256_GCM_SHA384,
            cipher_suites::TLS_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            cipher_suites::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            cipher_suites::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            cipher_suites::TLS_RSA_WITH_AES_128_GCM_SHA256,
            cipher_suites::TLS_RSA_WITH_AES_256_GCM_SHA384,
        ],

        extensions: vec![
            ExtensionId::Grease,
            ExtensionId::ServerName,
            ExtensionId::ExtendedMasterSecret,
            ExtensionId::RenegotiationInfo,
            ExtensionId::SupportedGroups,
            ExtensionId::EcPointFormats,
            ExtensionId::SessionTicket,
            ExtensionId::ApplicationLayerProtocolNegotiation,
            ExtensionId::StatusRequest,
            ExtensionId::SignatureAlgorithms,
            ExtensionId::SignedCertificateTimestamp,
            ExtensionId::KeyShare,
            ExtensionId::PskKeyExchangeModes,
            ExtensionId::SupportedVersions,
            ExtensionId::CompressCertificate,
            ExtensionId::Grease,
            ExtensionId::Padding,
        ],

        compression_methods: vec![0],

        grease_style: GreaseStyle::Chrome,

        // X25519 first for mobile efficiency
        supported_groups: vec![
            NamedGroup::Grease,
            NamedGroup::X25519,
            NamedGroup::Secp256r1,
            NamedGroup::Secp384r1,
        ],

        alpn_protocols: vec![b"h2".to_vec(), b"http/1.1".to_vec()],

        signature_algorithms: vec![
            signature_algorithms::ECDSA_SECP256R1_SHA256,
            signature_algorithms::RSA_PSS_RSAE_SHA256,
            signature_algorithms::RSA_PKCS1_SHA256,
            signature_algorithms::ECDSA_SECP384R1_SHA384,
            signature_algorithms::RSA_PSS_RSAE_SHA384,
            signature_algorithms::RSA_PKCS1_SHA384,
            signature_algorithms::RSA_PSS_RSAE_SHA512,
            signature_algorithms::RSA_PKCS1_SHA512,
        ],

        signature_algorithms_cert: None,

        psk_key_exchange_modes: vec![1],

        supported_versions: vec![
            0x7A7A, // GREASE
            versions::TLS13,
            versions::TLS12,
        ],

        ec_point_formats: vec![0],

        record_size_limit: Some(16385),

        compress_certificate: Some(vec![2]), // Brotli

        session_ticket: None,

        padding_target: Some(512),
    }
}

/// Android 12+ Chrome/WebView (similar to Android 11 with minor updates)
pub fn android_12() -> ClientHelloSpec {
    android_11() // Very similar, can differentiate later if needed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_android_prioritizes_chacha() {
        let spec = android_11();

        // Find first non-GREASE TLS 1.3 cipher
        let first_tls13 = spec
            .cipher_suites
            .iter()
            .find(|&&c| c >= 0x1301 && c <= 0x1305)
            .unwrap();

        // Should be AES-128-GCM (0x1301) first in TLS 1.3
        assert_eq!(*first_tls13, cipher_suites::TLS_AES_128_GCM_SHA256);

        // But for TLS 1.2, ChaCha should come before AES
        let chacha_pos = spec
            .cipher_suites
            .iter()
            .position(|&c| c == cipher_suites::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256);
        let aes_pos = spec
            .cipher_suites
            .iter()
            .position(|&c| c == cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);

        assert!(chacha_pos.unwrap() < aes_pos.unwrap());
    }

    #[test]
    fn test_android_has_x25519_first() {
        let spec = android_11();

        // X25519 should be first non-GREASE group
        let first_real_group = spec
            .supported_groups
            .iter()
            .find(|g| !matches!(g, NamedGroup::Grease))
            .unwrap();

        assert_eq!(*first_real_group, NamedGroup::X25519);
    }
}
