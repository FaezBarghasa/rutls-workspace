//! Randomized browser fingerprint.
//!
//! This preset generates a unique fingerprint for each connection by
//! randomizing cipher suite order, extension order, and other parameters.
//! This is similar to uTLS's HelloRandomized.

use crate::spec::{cipher_suites, signature_algorithms, versions};
use rand::seq::SliceRandom;
use rand::Rng;
use rutls_core::spec::{ClientHelloSpec, ExtensionId, GreaseStyle, NamedGroup};

/// Generate a randomized TLS fingerprint.
///
/// This creates a unique fingerprint for each call by:
/// - Shuffling cipher suite order
/// - Randomizing extension order (while keeping some fixed)
/// - Adding padding if needed to reach 512 bytes
/// - Using random GREASE values
///
/// This is useful for evading fingerprint-based blocking that relies
/// on consistent ClientHello patterns.
pub fn randomized() -> ClientHelloSpec {
    let mut rng = rand::thread_rng();

    // Build a pool of cipher suites and shuffle them
    let mut ciphers = vec![
        cipher_suites::TLS_AES_128_GCM_SHA256,
        cipher_suites::TLS_AES_256_GCM_SHA384,
        cipher_suites::TLS_CHACHA20_POLY1305_SHA256,
        cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        cipher_suites::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        cipher_suites::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        cipher_suites::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        cipher_suites::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        cipher_suites::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    ];
    ciphers.shuffle(&mut rng);

    // Add a GREASE value at the beginning
    let grease_cipher = *rutls_core::grease::GREASE_VALUES.choose(&mut rng).unwrap();
    ciphers.insert(0, grease_cipher);

    // Fixed extensions that must appear in specific positions
    let mut extensions = vec![
        ExtensionId::Grease,     // GREASE at start
        ExtensionId::ServerName, // SNI must be early
    ];

    // Shuffleable extensions
    let mut shuffleable = vec![
        ExtensionId::ExtendedMasterSecret,
        ExtensionId::RenegotiationInfo,
        ExtensionId::SupportedGroups,
        ExtensionId::EcPointFormats,
        ExtensionId::SessionTicket,
        ExtensionId::ApplicationLayerProtocolNegotiation,
        ExtensionId::StatusRequest,
        ExtensionId::SignedCertificateTimestamp,
        ExtensionId::SignatureAlgorithms,
    ];
    shuffleable.shuffle(&mut rng);
    extensions.extend(shuffleable);

    // Add required late extensions
    extensions.push(ExtensionId::KeyShare);
    extensions.push(ExtensionId::PskKeyExchangeModes);
    extensions.push(ExtensionId::SupportedVersions);

    // Randomly decide whether to add optional extensions
    if rng.gen_bool(0.7) {
        extensions.push(ExtensionId::CompressCertificate);
    }

    // Add another GREASE before padding
    extensions.push(ExtensionId::Grease);

    // Always add padding to reach ~512 bytes
    extensions.push(ExtensionId::Padding);

    // Randomize supported groups order
    let mut groups = vec![
        NamedGroup::Grease,
        NamedGroup::X25519,
        NamedGroup::Secp256r1,
        NamedGroup::Secp384r1,
    ];
    // Keep GREASE first, shuffle the rest
    let mut rest = groups.split_off(1);
    rest.shuffle(&mut rng);
    groups.extend(rest);

    // Randomize signature algorithms order
    let mut sig_algs = vec![
        signature_algorithms::ECDSA_SECP256R1_SHA256,
        signature_algorithms::RSA_PSS_RSAE_SHA256,
        signature_algorithms::RSA_PKCS1_SHA256,
        signature_algorithms::ECDSA_SECP384R1_SHA384,
        signature_algorithms::RSA_PSS_RSAE_SHA384,
        signature_algorithms::RSA_PKCS1_SHA384,
        signature_algorithms::RSA_PSS_RSAE_SHA512,
        signature_algorithms::RSA_PKCS1_SHA512,
    ];
    sig_algs.shuffle(&mut rng);

    // Randomize ALPN order
    let mut alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    if rng.gen_bool(0.5) {
        alpn.reverse();
    }

    // Random supported versions order (but keep TLS 1.3 first)
    let grease_version = *rutls_core::grease::GREASE_VALUES.choose(&mut rng).unwrap();
    let supported_versions = vec![grease_version, versions::TLS13, versions::TLS12];

    ClientHelloSpec {
        tls_vers_min: versions::TLS10,
        tls_vers_max: versions::TLS12,
        cipher_suites: ciphers,
        extensions,
        compression_methods: vec![0],
        grease_style: GreaseStyle::Random,
        supported_groups: groups,
        alpn_protocols: alpn,
        signature_algorithms: sig_algs,
        signature_algorithms_cert: None,
        psk_key_exchange_modes: vec![1],
        supported_versions,
        ec_point_formats: vec![0],
        record_size_limit: Some(16385),
        compress_certificate: if rng.gen_bool(0.5) {
            Some(vec![2]) // Brotli
        } else {
            None
        },
        session_ticket: None,
        padding_target: Some(512), // Target 512 bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_randomized_generates_different_specs() {
        let spec1 = randomized();
        let spec2 = randomized();

        // They should both be valid
        assert!(!spec1.cipher_suites.is_empty());
        assert!(!spec2.cipher_suites.is_empty());

        // They should likely be different (though not guaranteed)
        // At least check they're both reasonable
        assert!(spec1.extensions.len() > 10);
        assert!(spec2.extensions.len() > 10);
    }

    #[test]
    fn test_randomized_has_required_extensions() {
        let spec = randomized();

        // Must have SNI
        assert!(spec.extensions.contains(&ExtensionId::ServerName));

        // Must have KeyShare
        assert!(spec.extensions.contains(&ExtensionId::KeyShare));

        // Must have SupportedVersions
        assert!(spec.extensions.contains(&ExtensionId::SupportedVersions));

        // Must have Padding
        assert!(spec.extensions.contains(&ExtensionId::Padding));
    }

    #[test]
    fn test_randomized_has_grease() {
        let spec = randomized();

        // Should have GREASE in extensions
        assert!(spec.extensions.contains(&ExtensionId::Grease));

        // Should have GREASE in supported groups
        assert!(spec.supported_groups.contains(&NamedGroup::Grease));
    }
}
