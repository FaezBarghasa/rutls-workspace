//! QQ Browser fingerprint presets.
//!
//! QQ Browser is a popular Chinese browser based on Chromium.
//! It often uses a mix of TLS 1.2 and 1.3 ciphers.

use crate::spec::{cipher_suites, signature_algorithms, versions};
use rutls_core::spec::{ClientHelloSpec, ExtensionId, GreaseStyle, NamedGroup};

/// QQ Browser TLS fingerprint
///
/// Characteristics:
/// - Mix of TLS 1.2 and 1.3 ciphers
/// - Sometimes includes older cipher suites for compatibility
/// - Similar extension order to Chrome but with variations
pub fn qq_browser() -> ClientHelloSpec {
    ClientHelloSpec {
        tls_vers_min: versions::TLS10,
        tls_vers_max: versions::TLS12,

        cipher_suites: vec![
            0x8A8A, // GREASE
            cipher_suites::TLS_AES_128_GCM_SHA256,
            cipher_suites::TLS_AES_256_GCM_SHA384,
            cipher_suites::TLS_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            cipher_suites::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            cipher_suites::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_RSA_WITH_AES_128_GCM_SHA256,
            cipher_suites::TLS_RSA_WITH_AES_256_GCM_SHA384,
            // QQ sometimes includes legacy ciphers
            cipher_suites::TLS_RSA_WITH_AES_128_CBC_SHA,
            cipher_suites::TLS_RSA_WITH_AES_256_CBC_SHA,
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
            ExtensionId::Grease,
            ExtensionId::Padding,
        ],

        compression_methods: vec![0],

        grease_style: GreaseStyle::Random,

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
            0x9A9A, // GREASE
            versions::TLS13,
            versions::TLS12,
            versions::TLS11,
        ],

        ec_point_formats: vec![0],

        record_size_limit: None,

        compress_certificate: None,

        session_ticket: None,

        padding_target: Some(256),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_qq_has_legacy_ciphers() {
        let spec = qq_browser();

        // Should include some legacy ciphers
        assert!(spec
            .cipher_suites
            .contains(&cipher_suites::TLS_RSA_WITH_AES_128_CBC_SHA));
    }

    #[test]
    fn test_qq_has_secp521r1() {
        let spec = qq_browser();

        // QQ includes secp521r1
        assert!(spec.supported_groups.contains(&NamedGroup::Secp521r1));
    }
}
