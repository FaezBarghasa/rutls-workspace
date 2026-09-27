//! 360 Browser fingerprint presets.
//!
//! 360 Secure Browser is another popular Chinese browser.
//! For MVP, this mimics Chrome 100 with specific modifications.

use crate::spec::{cipher_suites, signature_algorithms, versions};
use rutls_core::spec::{ClientHelloSpec, ExtensionId, GreaseStyle, NamedGroup};

/// 360 Browser compatible fingerprint
///
/// Mimics Chrome 100 behavior with Chinese market customizations:
/// - Includes both modern and legacy cipher suites
/// - Conservative extension set
/// - GREASE disabled
pub fn compatible() -> ClientHelloSpec {
    ClientHelloSpec {
        tls_vers_min: versions::TLS10,
        tls_vers_max: versions::TLS12,

        cipher_suites: vec![
            cipher_suites::TLS_AES_128_GCM_SHA256,
            cipher_suites::TLS_AES_256_GCM_SHA384,
            cipher_suites::TLS_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            cipher_suites::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            cipher_suites::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_RSA_WITH_AES_128_GCM_SHA256,
            cipher_suites::TLS_RSA_WITH_AES_256_GCM_SHA384,
            // Legacy support
            cipher_suites::TLS_RSA_WITH_AES_128_CBC_SHA,
            cipher_suites::TLS_RSA_WITH_AES_256_CBC_SHA,
            cipher_suites::TLS_RSA_WITH_3DES_EDE_CBC_SHA,
        ],

        extensions: vec![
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
            ExtensionId::Padding,
        ],

        compression_methods: vec![0],

        grease_style: GreaseStyle::None,

        supported_groups: vec![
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
            signature_algorithms::RSA_PKCS1_SHA1,
        ],

        signature_algorithms_cert: None,

        psk_key_exchange_modes: vec![1],

        supported_versions: vec![versions::TLS13, versions::TLS12],

        ec_point_formats: vec![0],

        record_size_limit: None,

        compress_certificate: None,

        session_ticket: None,

        padding_target: Some(256),
    }
}

/// 360 Secure Browser main preset
pub fn three_six_zero() -> ClientHelloSpec {
    compatible()
}

/// Alias for consistency
pub fn browser_360() -> ClientHelloSpec {
    compatible()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_360_has_3des() {
        let spec = compatible();

        // Should include 3DES for legacy compatibility
        assert!(spec
            .cipher_suites
            .contains(&cipher_suites::TLS_RSA_WITH_3DES_EDE_CBC_SHA));
    }

    #[test]
    fn test_360_conservative_groups() {
        let spec = compatible();

        // Should not include secp521r1 (more conservative than QQ)
        assert!(!spec.supported_groups.contains(&NamedGroup::Secp521r1));
    }

    #[test]
    fn test_360_no_grease() {
        let spec = compatible();

        // GREASE should be disabled
        assert_eq!(spec.grease_style, GreaseStyle::None);
    }
}
