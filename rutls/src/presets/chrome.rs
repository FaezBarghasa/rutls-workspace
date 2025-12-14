//! Chrome browser fingerprint presets.
//!
//! Based on analysis of Chrome's TLS ClientHello from various versions.
//! Reference: https://github.com/AykutSarac/ja3-chrome-fingerprints

use crate::spec::{cipher_suites, compress_certificate, signature_algorithms, versions};
use rutls_core::spec::{ClientHelloSpec, ExtensionId, GreaseStyle, NamedGroup};

/// Chrome 120+ TLS fingerprint
///
/// This matches the ClientHello sent by Chrome 120 on Windows/macOS/Linux.
pub fn chrome_120() -> ClientHelloSpec {
    ClientHelloSpec {
        tls_vers_min: versions::TLS10,
        tls_vers_max: versions::TLS12, // Record layer version

        cipher_suites: vec![
            0xDADA, // GREASE
            cipher_suites::TLS_AES_128_GCM_SHA256,
            cipher_suites::TLS_AES_256_GCM_SHA384,
            cipher_suites::TLS_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            cipher_suites::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            cipher_suites::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            cipher_suites::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            cipher_suites::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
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
            ExtensionId::ApplicationSettings,
            ExtensionId::Grease,
            ExtensionId::Padding,
        ],

        compression_methods: vec![0], // null compression

        grease_style: GreaseStyle::Chrome,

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

        psk_key_exchange_modes: vec![1], // psk_dhe_ke

        supported_versions: vec![
            0x4A4A, // GREASE
            versions::TLS13,
            versions::TLS12,
        ],

        ec_point_formats: vec![0], // uncompressed

        record_size_limit: Some(16385),

        compress_certificate: Some(vec![compress_certificate::BROTLI]),

        session_ticket: None,

        padding_target: Some(512), // Chrome pads to 512 bytes
    }
}

/// Chrome 118 TLS fingerprint
pub fn chrome_118() -> ClientHelloSpec {
    let mut spec = chrome_120();
    // Chrome 118 has slightly different extension order
    spec.extensions = vec![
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
    ];
    spec
}

/// Chrome 110 TLS fingerprint
pub fn chrome_110() -> ClientHelloSpec {
    let mut spec = chrome_120();
    // Chrome 110 doesn't have ApplicationSettings (ALPS)
    spec.extensions = vec![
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
    ];
    spec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chrome_120_has_grease() {
        let spec = chrome_120();
        assert_eq!(spec.grease_style, GreaseStyle::Chrome);
        assert!(spec.extensions.contains(&ExtensionId::Grease));
    }

    #[test]
    fn test_chrome_120_has_tls13() {
        let spec = chrome_120();
        assert!(spec.supported_versions.contains(&versions::TLS13));
    }

    #[test]
    fn test_chrome_cipher_order() {
        let spec = chrome_120();
        // First non-GREASE cipher should be AES-128-GCM
        let first_real = spec
            .cipher_suites
            .iter()
            .find(|&&c| (c & 0x0f0f) != 0x0a0a)
            .unwrap();
        assert_eq!(*first_real, cipher_suites::TLS_AES_128_GCM_SHA256);
    }
}
