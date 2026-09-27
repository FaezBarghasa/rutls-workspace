//! Microsoft Edge browser fingerprint presets.
//!
//! Edge is Chromium-based and very similar to Chrome, with minor differences.

use crate::spec::{cipher_suites, compress_certificate, signature_algorithms, versions};
use rutls_core::spec::{ClientHelloSpec, ExtensionId, GreaseStyle, NamedGroup};

/// Microsoft Edge (Chromium-based) TLS fingerprint
///
/// Very similar to Chrome 120 but may have subtle differences in
/// extension order or GREASE values in future versions.
pub fn edge_latest() -> ClientHelloSpec {
    ClientHelloSpec {
        tls_vers_min: versions::TLS10,
        tls_vers_max: versions::TLS12,

        cipher_suites: vec![
            0xCACA, // GREASE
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

        compression_methods: vec![0],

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

        psk_key_exchange_modes: vec![1],

        supported_versions: vec![
            0x5A5A, // GREASE
            versions::TLS13,
            versions::TLS12,
        ],

        ec_point_formats: vec![0],

        record_size_limit: Some(16385),

        compress_certificate: Some(vec![compress_certificate::BROTLI]),

        session_ticket: None,

        padding_target: Some(512),
    }
}

/// Alias for Edge latest
pub fn edge() -> ClientHelloSpec {
    edge_latest()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_edge_has_chrome_like_structure() {
        let spec = edge();

        // Should have similar structure to Chrome
        assert!(spec.extensions.contains(&ExtensionId::ApplicationSettings));
        assert_eq!(spec.grease_style, GreaseStyle::Chrome);
    }
}
