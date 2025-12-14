//! QUIC/HTTP3 support via quiche.
//!
//! This module provides QUIC connection support with fingerprint customization.
//! It translates ClientHelloSpec to quiche configuration while maintaining
//! single-BoringSSL linkage.

#[cfg(feature = "quic")]
use quiche;

use rutls_core::spec::{ClientHelloSpec, GreaseStyle};
use std::sync::Arc;

/// Error types for QUIC operations
#[derive(Debug)]
pub enum QuicError {
    /// Configuration error
    Config(String),
    /// Connection error
    Connection(String),
    /// Invalid parameter
    InvalidParameter(String),
}

impl std::fmt::Display for QuicError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(e) => write!(f, "QUIC config error: {}", e),
            Self::Connection(e) => write!(f, "QUIC connection error: {}", e),
            Self::InvalidParameter(e) => write!(f, "Invalid parameter: {}", e),
        }
    }
}

impl std::error::Error for QuicError {}

#[cfg(feature = "quic")]
impl From<quiche::Error> for QuicError {
    fn from(e: quiche::Error) -> Self {
        Self::Connection(format!("{:?}", e))
    }
}

/// Translate ClientHelloSpec to quiche configuration.
///
/// This applies as much of the fingerprint spec as possible to quiche's config.
/// Note: quiche doesn't support full ClientHello reordering, but we can configure:
/// - Cipher suites
/// - GREASE
/// - ALPN protocols
/// - TLS versions
#[cfg(feature = "quic")]
pub fn spec_to_quiche_config(spec: &ClientHelloSpec) -> Result<quiche::Config, QuicError> {
    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION)
        .map_err(|e| QuicError::Config(format!("Failed to create config: {:?}", e)))?;

    // 1. Map cipher suites to OpenSSL cipher string format
    let cipher_string = map_ciphers_to_openssl_string(&spec.cipher_suites);
    if !cipher_string.is_empty() {
        config
            .set_ciphers(&cipher_string)
            .map_err(|e| QuicError::Config(format!("Failed to set ciphers: {:?}", e)))?;
    }

    // 2. Enable GREASE if specified
    match spec.grease_style {
        GreaseStyle::None => {
            config.grease(false);
        }
        _ => {
            config.grease(true);
        }
    }

    // 3. Set ALPN protocols
    // For HTTP/3, this should typically be ["h3"]
    let alpn_vec: Vec<&[u8]> = spec.alpn_protocols.iter().map(|p| p.as_slice()).collect();
    if !alpn_vec.is_empty() {
        config
            .set_application_protos(&alpn_vec)
            .map_err(|e| QuicError::Config(format!("Failed to set ALPN: {:?}", e)))?;
    }

    // 4. Set TLS version constraints
    // quiche uses TLS 1.3 for QUIC, but we respect the spec's constraints
    // Note: QUIC requires TLS 1.3, so we can't actually use older versions
    if spec.tls_vers_max < 0x0304 {
        // TLS 1.3 is 0x0304
        log::warn!(
            "QUIC requires TLS 1.3, but spec specifies max version {:04x}. Using TLS 1.3 anyway.",
            spec.tls_vers_max
        );
    }

    // 5. Additional quiche-specific settings
    config.set_max_idle_timeout(30000); // 30 seconds
    config.set_max_recv_udp_payload_size(1350);
    config.set_max_send_udp_payload_size(1350);
    config.set_initial_max_data(10_000_000);
    config.set_initial_max_stream_data_bidi_local(1_000_000);
    config.set_initial_max_stream_data_bidi_remote(1_000_000);
    config.set_initial_max_streams_bidi(100);
    config.set_initial_max_streams_uni(100);
    config.set_disable_active_migration(true);

    Ok(config)
}

/// Map TLS cipher suite IDs to OpenSSL cipher string format.
///
/// This is a best-effort mapping. Some cipher suites may not have
/// direct OpenSSL equivalents.
#[cfg(feature = "quic")]
fn map_ciphers_to_openssl_string(cipher_suites: &[u16]) -> String {
    let mut cipher_names = Vec::new();

    for &cipher in cipher_suites {
        // Skip GREASE values
        if rutls_core::grease::is_grease(cipher) {
            continue;
        }

        let name = match cipher {
            // TLS 1.3 ciphers
            0x1301 => "TLS_AES_128_GCM_SHA256",
            0x1302 => "TLS_AES_256_GCM_SHA384",
            0x1303 => "TLS_CHACHA20_POLY1305_SHA256",

            // TLS 1.2 ECDHE ciphers (for reference, though QUIC uses TLS 1.3)
            0xc02b => "ECDHE-ECDSA-AES128-GCM-SHA256",
            0xc02f => "ECDHE-RSA-AES128-GCM-SHA256",
            0xc02c => "ECDHE-ECDSA-AES256-GCM-SHA384",
            0xc030 => "ECDHE-RSA-AES256-GCM-SHA384",
            0xcca9 => "ECDHE-ECDSA-CHACHA20-POLY1305",
            0xcca8 => "ECDHE-RSA-CHACHA20-POLY1305",

            _ => continue, // Unknown cipher, skip
        };

        cipher_names.push(name);
    }

    cipher_names.join(":")
}

/// QUIC client connection wrapper with fingerprint support.
///
/// This wraps a quiche::Connection and provides fingerprint-aware configuration.
#[cfg(feature = "quic")]
pub struct RutlsQuicClient {
    /// The quiche connection
    connection: quiche::Connection,

    /// The fingerprint spec used
    spec: Option<ClientHelloSpec>,
}

#[cfg(feature = "quic")]
impl RutlsQuicClient {
    /// Create a new QUIC client connection with a fingerprint spec.
    ///
    /// # Arguments
    ///
    /// * `spec` - The fingerprint specification to apply
    /// * `scid` - Source Connection ID
    /// * `local_addr` - Local socket address
    /// * `peer_addr` - Peer socket address
    /// * `server_name` - Server name for SNI
    pub fn new(
        spec: ClientHelloSpec,
        scid: quiche::ConnectionId<'static>,
        local_addr: std::net::SocketAddr,
        peer_addr: std::net::SocketAddr,
        server_name: Option<&str>,
    ) -> Result<Self, QuicError> {
        let mut config = spec_to_quiche_config(&spec)?;

        // Set server name if provided
        if let Some(name) = server_name {
            config.set_server_name(name);
        }

        // Create the connection
        let connection = quiche::connect(server_name, &scid, local_addr, peer_addr, &mut config)?;

        Ok(Self {
            connection,
            spec: Some(spec),
        })
    }

    /// Create a QUIC client with default configuration (no fingerprint).
    pub fn new_default(
        scid: quiche::ConnectionId<'static>,
        local_addr: std::net::SocketAddr,
        peer_addr: std::net::SocketAddr,
        server_name: Option<&str>,
    ) -> Result<Self, QuicError> {
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION)
            .map_err(|e| QuicError::Config(format!("{:?}", e)))?;

        // Default ALPN for HTTP/3
        config
            .set_application_protos(&[b"h3"])
            .map_err(|e| QuicError::Config(format!("{:?}", e)))?;

        if let Some(name) = server_name {
            config.set_server_name(name);
        }

        let connection = quiche::connect(server_name, &scid, local_addr, peer_addr, &mut config)?;

        Ok(Self {
            connection,
            spec: None,
        })
    }

    /// Get a reference to the underlying quiche connection.
    pub fn connection(&self) -> &quiche::Connection {
        &self.connection
    }

    /// Get a mutable reference to the underlying quiche connection.
    pub fn connection_mut(&mut self) -> &mut quiche::Connection {
        &mut self.connection
    }

    /// Get the fingerprint spec used, if any.
    pub fn spec(&self) -> Option<&ClientHelloSpec> {
        self.spec.as_ref()
    }

    /// Check if the connection is established.
    pub fn is_established(&self) -> bool {
        self.connection.is_established()
    }

    /// Check if the connection is closed.
    pub fn is_closed(&self) -> bool {
        self.connection.is_closed()
    }
}

#[cfg(feature = "quic")]
impl std::fmt::Debug for RutlsQuicClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RutlsQuicClient")
            .field("has_spec", &self.spec.is_some())
            .field("is_established", &self.is_established())
            .field("is_closed", &self.is_closed())
            .finish()
    }
}

// Stub implementations when quic feature is not enabled
#[cfg(not(feature = "quic"))]
pub struct RutlsQuicClient;

#[cfg(not(feature = "quic"))]
impl RutlsQuicClient {
    pub fn new(
        _spec: ClientHelloSpec,
        _scid: &[u8],
        _local_addr: std::net::SocketAddr,
        _peer_addr: std::net::SocketAddr,
        _server_name: Option<&str>,
    ) -> Result<Self, QuicError> {
        Err(QuicError::Config(
            "QUIC support not enabled. Enable the 'quic' feature.".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(feature = "quic")]
    fn test_cipher_mapping() {
        let ciphers = vec![
            0x1301, // TLS_AES_128_GCM_SHA256
            0x1302, // TLS_AES_256_GCM_SHA384
            0x1303, // TLS_CHACHA20_POLY1305_SHA256
        ];

        let cipher_string = map_ciphers_to_openssl_string(&ciphers);
        assert!(cipher_string.contains("TLS_AES_128_GCM_SHA256"));
        assert!(cipher_string.contains("TLS_AES_256_GCM_SHA384"));
        assert!(cipher_string.contains("TLS_CHACHA20_POLY1305_SHA256"));
    }

    #[test]
    #[cfg(feature = "quic")]
    fn test_grease_filtering() {
        let ciphers = vec![
            0x0a0a, // GREASE
            0x1301, // TLS_AES_128_GCM_SHA256
        ];

        let cipher_string = map_ciphers_to_openssl_string(&ciphers);
        assert!(!cipher_string.contains("0a0a"));
        assert!(cipher_string.contains("TLS_AES_128_GCM_SHA256"));
    }
}
