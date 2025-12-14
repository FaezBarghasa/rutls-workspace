//! TLS ClientHello specification types.
//!
//! This module re-exports and extends the core spec types from rutls-core.

// Re-export core types
pub use rutls_core::grease::{is_grease, GreaseGenerator, GreaseValue, GREASE_VALUES};
pub use rutls_core::spec::{
    ClientHelloSpec, CompressionMethod, ExtensionId, GreaseStyle, NamedGroup,
};

/// TLS version constants
pub mod versions {
    /// SSL 3.0 (legacy, insecure)
    pub const SSL30: u16 = 0x0300;
    /// TLS 1.0
    pub const TLS10: u16 = 0x0301;
    /// TLS 1.1
    pub const TLS11: u16 = 0x0302;
    /// TLS 1.2
    pub const TLS12: u16 = 0x0303;
    /// TLS 1.3
    pub const TLS13: u16 = 0x0304;
}

/// Common cipher suite constants
pub mod cipher_suites {
    // TLS 1.3 cipher suites
    pub const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
    pub const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
    pub const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
    pub const TLS_AES_128_CCM_SHA256: u16 = 0x1304;

    // TLS 1.2 ECDHE cipher suites
    pub const TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: u16 = 0xC02B;
    pub const TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: u16 = 0xC02F;
    pub const TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: u16 = 0xC02C;
    pub const TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: u16 = 0xC030;
    pub const TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: u16 = 0xCCA9;
    pub const TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: u16 = 0xCCA8;

    // TLS 1.2 RSA cipher suites (less secure, for compatibility)
    pub const TLS_RSA_WITH_AES_128_GCM_SHA256: u16 = 0x009C;
    pub const TLS_RSA_WITH_AES_256_GCM_SHA384: u16 = 0x009D;
    pub const TLS_RSA_WITH_AES_128_CBC_SHA: u16 = 0x002F;
    pub const TLS_RSA_WITH_AES_256_CBC_SHA: u16 = 0x0035;
    pub const TLS_RSA_WITH_3DES_EDE_CBC_SHA: u16 = 0x000A;
}

/// Common signature algorithm constants
pub mod signature_algorithms {
    // ECDSA
    pub const ECDSA_SECP256R1_SHA256: u16 = 0x0403;
    pub const ECDSA_SECP384R1_SHA384: u16 = 0x0503;
    pub const ECDSA_SECP521R1_SHA512: u16 = 0x0603;

    // RSA-PSS
    pub const RSA_PSS_RSAE_SHA256: u16 = 0x0804;
    pub const RSA_PSS_RSAE_SHA384: u16 = 0x0805;
    pub const RSA_PSS_RSAE_SHA512: u16 = 0x0806;

    // RSA PKCS#1 v1.5
    pub const RSA_PKCS1_SHA256: u16 = 0x0401;
    pub const RSA_PKCS1_SHA384: u16 = 0x0501;
    pub const RSA_PKCS1_SHA512: u16 = 0x0601;
    pub const RSA_PKCS1_SHA1: u16 = 0x0201;

    // Ed25519 and Ed448
    pub const ED25519: u16 = 0x0807;
    pub const ED448: u16 = 0x0808;
}

/// Certificate compression algorithm constants
pub mod compress_certificate {
    pub const ZLIB: u16 = 1;
    pub const BROTLI: u16 = 2;
    pub const ZSTD: u16 = 3;
}
