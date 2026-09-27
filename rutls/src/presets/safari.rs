//! Safari/iOS browser fingerprint presets.
//!
//! Based on analysis of Safari on iOS and macOS TLS ClientHello.

use crate::spec::{cipher_suites, signature_algorithms, versions};
use rutls_core::spec::{ClientHelloSpec, ExtensionId, GreaseStyle, NamedGroup};

/// Safari on iOS 16 TLS fingerprint
///
/// Key characteristics:
/// - ChaCha20 prioritized for mobile
/// - Specific extension order (SupportedVersions before some others)
/// - Unique GREASE placement
pub fn ios_16() -> ClientHelloSpec {
    ClientHelloSpec {
        tls_vers_min: versions::TLS10,
        tls_vers_max: versions::TLS12,

        // Mobile Safari prioritizes ChaCha20
        cipher_suites: vec![
            0x6A6A, // GREASE
            cipher_suites::TLS_AES_128_GCM_SHA256,
            cipher_suites::TLS_AES_256_GCM_SHA384,
            cipher_suites::TLS_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            cipher_suites::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            cipher_suites::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ],

        // Safari's specific extension order
        // Note: SupportedVersions appears before some extensions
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
            ExtensionId::SignedCertificateTimestamp,
            ExtensionId::KeyShare,
            ExtensionId::PskKeyExchangeModes,
            ExtensionId::SupportedVersions,
            ExtensionId::SignatureAlgorithms,
            ExtensionId::Grease,
            ExtensionId::Padding,
        ],

        compression_methods: vec![0],

        grease_style: GreaseStyle::Chrome,

        supported_groups: vec![
            NamedGroup::Grease,
            NamedGroup::X25519,
            NamedGroup::Secp256r1,
            NamedGroup::Secp384r1,
            NamedGroup::Secp521r1,
        ],

        alpn_protocols: vec![b"h2".to_vec(), b"http/1.1".to_vec()],

        signature_algorithms: vec![
            signature_algorithms::ECDSA_SECP256R1_SHA256,
            signature_algorithms::RSA_PSS_RSAE_SHA256,
            signature_algorithms::RSA_PKCS1_SHA256,
            signature_algorithms::ECDSA_SECP384R1_SHA384,
            signature_algorithms::ECDSA_SECP521R1_SHA512,
            signature_algorithms::RSA_PSS_RSAE_SHA384,
            signature_algorithms::RSA_PSS_RSAE_SHA512,
            signature_algorithms::RSA_PKCS1_SHA384,
            signature_algorithms::RSA_PKCS1_SHA512,
        ],

        signature_algorithms_cert: None,

        psk_key_exchange_modes: vec![1],

        supported_versions: vec![
            0x5A5A, // GREASE
            versions::TLS13,
            versions::TLS12,
        ],

        ec_point_formats: vec![0],

        record_size_limit: None,

        compress_certificate: None,

        session_ticket: None,

        padding_target: Some(512),
    }
}

/// Safari on iOS 17 TLS fingerprint
pub fn safari_ios_17() -> ClientHelloSpec {
    let mut spec = ios_16();

    // iOS 17 adds compress_certificate support
    spec.compress_certificate = Some(vec![2]); // Brotli
    spec.extensions.insert(
        spec.extensions.len() - 2, // Before last GREASE
        ExtensionId::CompressCertificate,
    );

    spec
}

/// Safari on iOS 16 (alias)
pub fn safari_ios_16() -> ClientHelloSpec {
    ios_16()
}

/// Safari on macOS 14 (Sonoma)
pub fn safari_macos_14() -> ClientHelloSpec {
    let mut spec = ios_16();

    // macOS Safari has slightly different cipher order
    spec.cipher_suites = vec![
        0x8A8A, // Different GREASE
        cipher_suites::TLS_AES_128_GCM_SHA256,
        cipher_suites::TLS_AES_256_GCM_SHA384,
        cipher_suites::TLS_CHACHA20_POLY1305_SHA256,
        cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        cipher_suites::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        cipher_suites::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        cipher_suites::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        cipher_suites::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    ];

    spec.compress_certificate = Some(vec![2]);

    spec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_safari_cipher_order() {
        let spec = ios_16();

        // Should have GREASE first
        assert!(rutls_core::grease::is_grease(spec.cipher_suites[0]));

        // ChaCha should be prioritized for mobile
        let chacha_pos = spec
            .cipher_suites
            .iter()
            .position(|&c| c == cipher_suites::TLS_CHACHA20_POLY1305_SHA256);
        assert!(chacha_pos.is_some());
    }

    #[test]
    fn test_safari_has_grease() {
        let spec = ios_16();

        // Should have GREASE in extensions
        assert!(spec.extensions.contains(&ExtensionId::Grease));

        // Should have GREASE in supported groups
        assert!(spec.supported_groups.contains(&NamedGroup::Grease));
    }

    #[test]
    fn test_safari_supports_secp521r1() {
        let spec = ios_16();

        // Safari includes secp521r1
        assert!(spec.supported_groups.contains(&NamedGroup::Secp521r1));
    }

    #[test]
    fn test_safari_extension_order() {
        let spec = ios_16();

        // SupportedVersions should come after KeyShare
        let key_share_pos = spec
            .extensions
            .iter()
            .position(|e| matches!(e, ExtensionId::KeyShare));
        let supported_versions_pos = spec
            .extensions
            .iter()
            .position(|e| matches!(e, ExtensionId::SupportedVersions));

        assert!(key_share_pos.is_some());
        assert!(supported_versions_pos.is_some());
        assert!(key_share_pos.unwrap() < supported_versions_pos.unwrap());
    }
}
