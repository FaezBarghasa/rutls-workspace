//! Firefox browser fingerprint presets.
//!
//! Based on analysis of Firefox's TLS ClientHello from various versions.

use crate::spec::{cipher_suites, signature_algorithms, versions};
use rutls_core::spec::{ClientHelloSpec, ExtensionId, GreaseStyle, NamedGroup};

/// Firefox 120+ TLS fingerprint
///
/// Firefox has a distinctly different extension order compared to Chrome.
pub fn firefox_120() -> ClientHelloSpec {
    ClientHelloSpec {
        tls_vers_min: versions::TLS10,
        tls_vers_max: versions::TLS12,

        cipher_suites: vec![
            cipher_suites::TLS_AES_128_GCM_SHA256,
            cipher_suites::TLS_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_AES_256_GCM_SHA384,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            cipher_suites::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            cipher_suites::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            cipher_suites::TLS_RSA_WITH_AES_128_GCM_SHA256,
            cipher_suites::TLS_RSA_WITH_AES_256_GCM_SHA384,
            // Firefox includes more legacy ciphers
            cipher_suites::TLS_RSA_WITH_AES_128_CBC_SHA,
            cipher_suites::TLS_RSA_WITH_AES_256_CBC_SHA,
        ],

        // Firefox extension order is different from Chrome
        extensions: vec![
            ExtensionId::ServerName,
            ExtensionId::ExtendedMasterSecret,
            ExtensionId::RenegotiationInfo,
            ExtensionId::SupportedGroups,
            ExtensionId::EcPointFormats,
            ExtensionId::SessionTicket,
            ExtensionId::ApplicationLayerProtocolNegotiation,
            ExtensionId::StatusRequest,
            ExtensionId::DelegatedCredentials,
            ExtensionId::KeyShare,
            ExtensionId::SupportedVersions,
            ExtensionId::SignatureAlgorithms,
            ExtensionId::PskKeyExchangeModes,
            ExtensionId::RecordSizeLimit,
            ExtensionId::Padding,
        ],

        compression_methods: vec![0],

        // Firefox is less aggressive with GREASE
        grease_style: GreaseStyle::Firefox,

        supported_groups: vec![
            NamedGroup::X25519,
            NamedGroup::Secp256r1,
            NamedGroup::Secp384r1,
            NamedGroup::Secp521r1,
        ],

        alpn_protocols: vec![b"h2".to_vec(), b"http/1.1".to_vec()],

        signature_algorithms: vec![
            signature_algorithms::ECDSA_SECP256R1_SHA256,
            signature_algorithms::ECDSA_SECP384R1_SHA384,
            signature_algorithms::ECDSA_SECP521R1_SHA512,
            signature_algorithms::RSA_PSS_RSAE_SHA256,
            signature_algorithms::RSA_PSS_RSAE_SHA384,
            signature_algorithms::RSA_PSS_RSAE_SHA512,
            signature_algorithms::RSA_PKCS1_SHA256,
            signature_algorithms::RSA_PKCS1_SHA384,
            signature_algorithms::RSA_PKCS1_SHA512,
            signature_algorithms::ECDSA_SECP256R1_SHA256, // ED25519 would go here
            signature_algorithms::RSA_PKCS1_SHA1,
        ],

        signature_algorithms_cert: None,

        psk_key_exchange_modes: vec![1], // psk_dhe_ke

        supported_versions: vec![versions::TLS13, versions::TLS12],

        ec_point_formats: vec![0], // uncompressed

        record_size_limit: Some(16385),

        compress_certificate: None, // Firefox doesn't use certificate compression by default

        session_ticket: None,

        padding_target: Some(128), // Firefox uses smaller padding
    }
}

/// Firefox 115 ESR TLS fingerprint
pub fn firefox_115() -> ClientHelloSpec {
    let mut spec = firefox_120();
    // Firefox 115 ESR has slightly different settings
    spec.extensions = vec![
        ExtensionId::ServerName,
        ExtensionId::ExtendedMasterSecret,
        ExtensionId::RenegotiationInfo,
        ExtensionId::SupportedGroups,
        ExtensionId::EcPointFormats,
        ExtensionId::SessionTicket,
        ExtensionId::ApplicationLayerProtocolNegotiation,
        ExtensionId::StatusRequest,
        ExtensionId::KeyShare,
        ExtensionId::SupportedVersions,
        ExtensionId::SignatureAlgorithms,
        ExtensionId::PskKeyExchangeModes,
        ExtensionId::RecordSizeLimit,
        ExtensionId::Padding,
    ];
    spec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_firefox_120_no_grease_in_extensions() {
        let spec = firefox_120();
        // Firefox doesn't put GREASE in extension list like Chrome
        assert!(!spec
            .extensions
            .iter()
            .any(|e| matches!(e, ExtensionId::Grease)));
    }

    #[test]
    fn test_firefox_cipher_order() {
        let spec = firefox_120();
        // Firefox prefers AES-128-GCM over AES-256
        assert_eq!(spec.cipher_suites[0], cipher_suites::TLS_AES_128_GCM_SHA256);
    }

    #[test]
    fn test_firefox_supported_groups() {
        let spec = firefox_120();
        // Firefox includes secp521r1
        assert!(spec.supported_groups.contains(&NamedGroup::Secp521r1));
    }
}
