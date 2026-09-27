//! Safari/iOS fingerprint presets.
//!
//! Based on analysis of Safari's TLS ClientHello from iOS and macOS.

use crate::spec::{cipher_suites, signature_algorithms, versions};
use rutls_core::spec::{ClientHelloSpec, ExtensionId, GreaseStyle, NamedGroup};

/// Safari on iOS 17+ TLS fingerprint
///
/// Apple's Safari has unique characteristics that distinguish it from Chrome/Firefox.
pub fn safari_ios_17() -> ClientHelloSpec {
    ClientHelloSpec {
        tls_vers_min: versions::TLS10,
        tls_vers_max: versions::TLS12,

        // Safari cipher suite order is unique
        cipher_suites: vec![
            0x1A1A, // GREASE
            cipher_suites::TLS_AES_128_GCM_SHA256,
            cipher_suites::TLS_AES_256_GCM_SHA384,
            cipher_suites::TLS_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            cipher_suites::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            cipher_suites::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_RSA_WITH_AES_256_GCM_SHA384,
            cipher_suites::TLS_RSA_WITH_AES_128_GCM_SHA256,
        ],

        // Safari extension order
        extensions: vec![
            ExtensionId::Grease,
            ExtensionId::ServerName,
            ExtensionId::ExtendedMasterSecret,
            ExtensionId::SupportedGroups,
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

        grease_style: GreaseStyle::Random, // Safari uses GREASE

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
            signature_algorithms::RSA_PKCS1_SHA1,
        ],

        signature_algorithms_cert: None,

        psk_key_exchange_modes: vec![1],

        supported_versions: vec![
            0x8A8A, // GREASE
            versions::TLS13,
            versions::TLS12,
        ],

        ec_point_formats: vec![], // Safari doesn't send ec_point_formats in TLS 1.3

        record_size_limit: None,

        compress_certificate: None, // Safari doesn't use certificate compression

        session_ticket: None,

        padding_target: Some(256),
    }
}

/// Safari on iOS 16 TLS fingerprint
pub fn safari_ios_16() -> ClientHelloSpec {
    let mut spec = safari_ios_17();

    // iOS 16 has slightly different extension order
    spec.extensions = vec![
        ExtensionId::Grease,
        ExtensionId::ServerName,
        ExtensionId::ExtendedMasterSecret,
        ExtensionId::SupportedGroups,
        ExtensionId::ApplicationLayerProtocolNegotiation,
        ExtensionId::StatusRequest,
        ExtensionId::SignatureAlgorithms,
        ExtensionId::SignedCertificateTimestamp,
        ExtensionId::KeyShare,
        ExtensionId::PskKeyExchangeModes,
        ExtensionId::SupportedVersions,
        ExtensionId::Grease,
        ExtensionId::Padding,
    ];

    spec
}

/// Safari on macOS Sonoma (14.x)
pub fn safari_macos_14() -> ClientHelloSpec {
    // macOS Safari is very similar to iOS Safari
    safari_ios_17()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_safari_has_grease() {
        let spec = safari_ios_17();
        assert!(spec.cipher_suites.iter().any(|&c| (c & 0x0f0f) == 0x0a0a));
    }

    #[test]
    fn test_safari_cipher_order() {
        let spec = safari_ios_17();
        // Safari prefers AES-256 over AES-128 for ECDHE
        let ecdhe_start = spec
            .cipher_suites
            .iter()
            .position(|&c| c == cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
        let ecdhe_128 = spec
            .cipher_suites
            .iter()
            .position(|&c| c == cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
        assert!(ecdhe_start.unwrap() < ecdhe_128.unwrap());
    }

    #[test]
    fn test_safari_supports_secp521r1() {
        let spec = safari_ios_17();
        assert!(spec.supported_groups.contains(&NamedGroup::Secp521r1));
    }
}
