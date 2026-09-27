//! Android browser fingerprint presets.
//!
//! Based on analysis of Android 11+ Chrome/WebView and OkHttp TLS ClientHello.

use crate::spec::{cipher_suites, signature_algorithms, versions};
use rutls_core::spec::{ClientHelloSpec, ExtensionId, GreaseStyle, NamedGroup};

/// Android 11+ OkHttp TLS fingerprint
///
/// Key characteristics:
/// - Strictly prioritizes ChaCha20-Poly1305 first
/// - Omits SupportedVersions if tls_vers_max is 1.2 (legacy compat)
/// - X25519 first in supported groups
pub fn android_11_okhttp() -> ClientHelloSpec {
    ClientHelloSpec {
        tls_vers_min: versions::TLS10,
        tls_vers_max: versions::TLS12,

        // OkHttp strictly prioritizes ChaCha20 for mobile performance
        cipher_suites: vec![
            0x6A6A, // GREASE
            cipher_suites::TLS_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_AES_128_GCM_SHA256,
            cipher_suites::TLS_AES_256_GCM_SHA384,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            cipher_suites::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            cipher_suites::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            cipher_suites::TLS_RSA_WITH_AES_128_GCM_SHA256,
            cipher_suites::TLS_RSA_WITH_AES_256_GCM_SHA384,
        ],

        // OkHttp extension order
        // Note: SupportedVersions may be omitted for TLS 1.2 compat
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

/// Android 11+ Chrome/WebView (standard)
pub fn android_11() -> ClientHelloSpec {
    android_11_okhttp()
}

/// Android 12+ Chrome/WebView (similar to Android 11 with minor updates)
pub fn android_12() -> ClientHelloSpec {
    let mut spec = android_11_okhttp();

    // Android 12+ may have slightly different GREASE
    spec.cipher_suites[0] = 0x8A8A;

    spec
}

/// Android 11+ with legacy TLS 1.2 compatibility
///
/// Omits SupportedVersions extension for compatibility with older servers
pub fn android_11_legacy() -> ClientHelloSpec {
    let mut spec = android_11_okhttp();

    // Remove SupportedVersions for TLS 1.2 compat
    spec.extensions
        .retain(|e| !matches!(e, ExtensionId::SupportedVersions));

    // Set max version to TLS 1.2
    spec.tls_vers_max = versions::TLS12;
    spec.supported_versions = vec![versions::TLS12, versions::TLS11];

    spec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_android_prioritizes_chacha() {
        let spec = android_11_okhttp();

        // Find first non-GREASE cipher
        let first_real_cipher = spec
            .cipher_suites
            .iter()
            .skip(1) // Skip GREASE
            .next()
            .unwrap();

        // Should be ChaCha20-Poly1305
        assert_eq!(
            *first_real_cipher,
            cipher_suites::TLS_CHACHA20_POLY1305_SHA256
        );
    }

    #[test]
    fn test_android_has_x25519_first() {
        let spec = android_11_okhttp();

        // X25519 should be first non-GREASE group
        let first_real_group = spec
            .supported_groups
            .iter()
            .find(|g| !matches!(g, NamedGroup::Grease))
            .unwrap();

        assert_eq!(*first_real_group, NamedGroup::X25519);
    }

    #[test]
    fn test_android_legacy_no_supported_versions() {
        let spec = android_11_legacy();

        // Should not have SupportedVersions extension
        assert!(!spec.extensions.contains(&ExtensionId::SupportedVersions));
    }

    #[test]
    fn test_android_has_compress_certificate() {
        let spec = android_11_okhttp();

        // Should support certificate compression
        assert!(spec.compress_certificate.is_some());
        assert_eq!(spec.compress_certificate.unwrap(), vec![2]); // Brotli
    }
}
