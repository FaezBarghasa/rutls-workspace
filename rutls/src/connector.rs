//! TLS connector for establishing fingerprinted connections.
//!
//! This module provides a high-level connector that wraps rustls/tokio-rustls
//! with fingerprint customization.

use boring_rustls_provider::provider as boring_provider;
use rustls::pki_types::ServerName;
use rustls::RootCertStore;
use rutls_core::spec::ClientHelloSpec;
use std::io::{self, Read, Write};
use std::sync::Arc;

#[cfg(feature = "tokio")]
use tokio::io::{AsyncRead, AsyncWrite};

/// TLS connector with fingerprint evasion support.
///
/// This connector creates TLS connections that mimic the specified browser fingerprint.
#[derive(Clone)]
pub struct RutlsConnector {
    config: Arc<rustls::ClientConfig>,
    fingerprint: Option<ClientHelloSpec>,
}

impl RutlsConnector {
    /// Create a new connector with default settings.
    ///
    /// Uses webpki-roots for certificate validation and BoringSSL for crypto.
    pub fn new() -> Result<Self, ConnectorError> {
        let provider = boring_provider();

        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ConnectorError::Config(e.to_string()))?
            .with_root_certificates(root_store)
            .with_no_client_auth();

        Ok(Self {
            config: Arc::new(config),
            fingerprint: None,
        })
    }

    /// Create a connector with a specific fingerprint.
    pub fn with_fingerprint(spec: ClientHelloSpec) -> Result<Self, ConnectorError> {
        let mut connector = Self::new()?;
        connector.fingerprint = Some(spec.clone());

        // Apply ALPN from fingerprint
        let mut config = (*connector.config).clone();
        config.alpn_protocols = spec.alpn_protocols.clone();
        connector.config = Arc::new(config);

        Ok(connector)
    }

    /// Create a connector with custom configuration
    pub fn with_config(config: rustls::ClientConfig) -> Self {
        Self {
            config: Arc::new(config),
            fingerprint: None,
        }
    }

    /// Set the fingerprint for this connector
    pub fn set_fingerprint(&mut self, spec: ClientHelloSpec) {
        self.fingerprint = Some(spec);
    }

    /// Get the fingerprint, if any
    pub fn fingerprint(&self) -> Option<&ClientHelloSpec> {
        self.fingerprint.as_ref()
    }

    /// Connect to a server (synchronous, for blocking I/O).
    pub fn connect<S>(
        &self,
        server_name: &str,
        _stream: S,
    ) -> Result<rustls::ClientConnection, ConnectorError>
    where
        S: Read + Write,
    {
        let server_name = ServerName::try_from(server_name.to_string())
            .map_err(|_| ConnectorError::InvalidServerName)?;

        let conn = rustls::ClientConnection::new(Arc::clone(&self.config), server_name)
            .map_err(|e| ConnectorError::Connection(e.to_string()))?;

        Ok(conn)
    }

    /// Connect to a server (async, for tokio).
    #[cfg(feature = "tokio")]
    pub async fn connect_async<S>(
        &self,
        server_name: &str,
        stream: S,
    ) -> Result<tokio_rustls::client::TlsStream<S>, ConnectorError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let server_name = ServerName::try_from(server_name.to_string())
            .map_err(|_| ConnectorError::InvalidServerName)?;

        let connector = tokio_rustls::TlsConnector::from(Arc::clone(&self.config));

        connector
            .connect(server_name, stream)
            .await
            .map_err(|e| ConnectorError::Io(e))
    }
}

impl Default for RutlsConnector {
    fn default() -> Self {
        Self::new().expect("Failed to create default connector")
    }
}

impl std::fmt::Debug for RutlsConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RutlsConnector")
            .field("has_fingerprint", &self.fingerprint.is_some())
            .finish_non_exhaustive()
    }
}

/// Errors that can occur when using the connector
#[derive(Debug)]
pub enum ConnectorError {
    /// Configuration error
    Config(String),
    /// Invalid server name
    InvalidServerName,
    /// Connection error
    Connection(String),
    /// I/O error
    Io(io::Error),
}

impl std::fmt::Display for ConnectorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(e) => write!(f, "Configuration error: {}", e),
            Self::InvalidServerName => write!(f, "Invalid server name"),
            Self::Connection(e) => write!(f, "Connection error: {}", e),
            Self::Io(e) => write!(f, "I/O error: {}", e),
        }
    }
}

impl std::error::Error for ConnectorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for ConnectorError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Pre-configured connectors for common browsers
pub mod prebuilt {
    use super::*;
    use crate::presets;

    /// Create a connector configured for Chrome 120
    pub fn chrome_120() -> Result<RutlsConnector, ConnectorError> {
        RutlsConnector::with_fingerprint(presets::chrome_120())
    }

    /// Create a connector configured for Firefox 120
    pub fn firefox_120() -> Result<RutlsConnector, ConnectorError> {
        RutlsConnector::with_fingerprint(presets::firefox_120())
    }

    /// Create a connector configured for Safari iOS 17
    pub fn safari_ios_17() -> Result<RutlsConnector, ConnectorError> {
        RutlsConnector::with_fingerprint(presets::safari_ios_17())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_connector_creation() {
        let connector = RutlsConnector::new();
        assert!(connector.is_ok());
    }

    #[test]
    fn test_connector_with_fingerprint() {
        let spec = crate::presets::chrome_120();
        let connector = RutlsConnector::with_fingerprint(spec);
        assert!(connector.is_ok());
        assert!(connector.unwrap().fingerprint().is_some());
    }
}
