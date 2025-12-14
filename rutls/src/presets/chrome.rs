use crate::spec::{ClientHelloSpec, ExtensionId, GreaseStyle};

// Based on uTLS Chrome 120 profile
// https://github.com/refraction-networking/utls/blob/master/u_tls.go
pub fn chrome_120() -> ClientHelloSpec {
    ClientHelloSpec {
        tls_vers_min: 0x0303, // TLS 1.2
        tls_vers_max: 0x0304, // TLS 1.3
        cipher_suites: vec![
            0xAAAA, // GREASE
            0x1301, // TLS_AES_128_GCM_SHA256
            0x1302, // TLS_AES_256_GCM_SHA384
            0x1303, // TLS_CHACHA20_POLY1305_SHA256
            0xC02B, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            0xC02F, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            0xC02C, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            0xC030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            0xCCA9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            0xCCA8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
            0x009C, // TLS_RSA_WITH_AES_128_GCM_SHA256
            0x009D, // TLS_RSA_WITH_AES_256_GCM_SHA384
            0x002F, // TLS_RSA_WITH_AES_128_CBC_SHA
            0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
            0x000A, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
        ],
        extensions: vec![
            ExtensionId::Grease,
            ExtensionId::ServerName,
            ExtensionId::StatusRequest,
            ExtensionId::SupportedGroups,
            ExtensionId::SupportedVersions,
            ExtensionId::SignatureAlgorithms,
            ExtensionId::ApplicationLayerProtocolNegotiation,
            ExtensionId::KeyShare,
            ExtensionId::Padding,
            // The following are not yet in the enum, you'll need to add them
            // ExtensionId::ExtendedMasterSecret,
            // ExtensionId::RenegotiationInfo,
            // ExtensionId::EcPointFormats,
            // ExtensionId::SessionTicket,
            // ExtensionId::PskKeyExchangeModes,
            // ExtensionId::CompressCertificate,
            // ExtensionId::ApplicationSettings,
        ],
        compression_methods: vec![0],
        grease_style: GreaseStyle::Random,
    }
}
