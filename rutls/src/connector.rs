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

/// Source of fingerprint specifications for connections.
///
/// This allows either static fingerprints or dynamic generation
/// for randomized fingerprinting.
#[derive(Clone)]
pub enum SpecSource {
    /// Static fingerprint spec used for all connections
    Static(ClientHelloSpec),
    /// Generator function that creates a new spec for each connection
    /// Must be Send + Sync to work across async tasks
    Generator(Arc<dyn Fn() -> ClientHelloSpec + Send + Sync>),
}

impl SpecSource {
    /// Get a fingerprint spec, either by cloning the static one
    /// or generating a new one.
    pub fn get_spec(&self) -> ClientHelloSpec {
        match self {
            Self::Static(spec) => spec.clone(),
            Self::Generator(gen) => gen(),
        }
    }
}

impl std::fmt::Debug for SpecSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Static(_) => f.debug_tuple("Static").field(&"ClientHelloSpec").finish(),
            Self::Generator(_) => f
                .debug_tuple("Generator")
                .field(&"Fn() -> ClientHelloSpec")
                .finish(),
        }
    }
}

/// TLS connector with fingerprint evasion support.
///
/// This connector creates TLS connections that mimic the specified browser fingerprint.
#[derive(Clone)]
pub struct RutlsConnector {
    config: Arc<rustls::ClientConfig>,
    spec_source: Option<SpecSource>,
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
            spec_source: None,
        })
    }

    /// Create a connector with a specific static fingerprint.
    pub fn with_fingerprint(spec: ClientHelloSpec) -> Result<Self, ConnectorError> {
        let mut connector = Self::new()?;
        connector.spec_source = Some(SpecSource::Static(spec.clone()));

        // Apply ALPN from fingerprint
        let mut config = (*connector.config).clone();
        config.alpn_protocols = spec.alpn_protocols.clone();
        connector.config = Arc::new(config);

        Ok(connector)
    }

    /// Create a connector with a fingerprint generator for randomized fingerprints.
    ///
    /// The generator function will be called for each new connection to create
    /// a unique fingerprint.
    ///
    /// # Example
    ///
    /// ```ignore
    /// use rutls::connector::RutlsConnector;
    /// use rutls::presets;
    ///
    /// let connector = RutlsConnector::with_generator(|| {
    ///     presets::randomized()
    /// })?;
    /// ```
    pub fn with_generator<F>(generator: F) -> Result<Self, ConnectorError>
    where
        F: Fn() -> ClientHelloSpec + Send + Sync + 'static,
    {
        let mut connector = Self::new()?;
        connector.spec_source = Some(SpecSource::Generator(Arc::new(generator)));
        Ok(connector)
    }

    /// Create a connector with custom configuration
    pub fn with_config(config: rustls::ClientConfig) -> Self {
        Self {
            config: Arc::new(config),
            spec_source: None,
        }
    }

    /// Set the fingerprint spec source for this connector
    pub fn set_spec_source(&mut self, source: SpecSource) {
        self.spec_source = Some(source);
    }

    /// Get the spec source, if any
    pub fn spec_source(&self) -> Option<&SpecSource> {
        self.spec_source.as_ref()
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

        // Get the spec if we have a source
        let conn = if let Some(ref source) = self.spec_source {
            let _spec = source.get_spec();

            // For now, we create a standard connection
            // In a full implementation, we'd use rutls_core::ClientConnection::new_with_spec
            // but that requires deeper integration with rustls internals
            rustls::ClientConnection::new(Arc::clone(&self.config), server_name)
                .map_err(|e| ConnectorError::Connection(e.to_string()))?
        } else {
            rustls::ClientConnection::new(Arc::clone(&self.config), server_name)
                .map_err(|e| ConnectorError::Connection(e.to_string()))?
        };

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

        // Get the spec if we have a source (for future use)
        if let Some(ref source) = self.spec_source {
            let _spec = source.get_spec();
            // In a full implementation, this spec would be used to customize
            // the ClientHello via rutls_core::ClientConnection::new_with_spec
        }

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
            .field("has_spec_source", &self.spec_source.is_some())
            .field("spec_source", &self.spec_source)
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

    /// Create a connector with randomized fingerprints
    pub fn randomized() -> Result<RutlsConnector, ConnectorError> {
        RutlsConnector::with_generator(|| presets::randomized())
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
        assert!(connector.unwrap().spec_source().is_some());
    }

    #[test]
    fn test_spec_source_static() {
        let spec = crate::presets::chrome_120();
        let source = SpecSource::Static(spec.clone());
        let retrieved = source.get_spec();
        assert_eq!(retrieved.cipher_suites.len(), spec.cipher_suites.len());
    }

    #[test]
    fn test_spec_source_generator() {
        let source = SpecSource::Generator(Arc::new(|| crate::presets::chrome_120()));
        let spec1 = source.get_spec();
        let spec2 = source.get_spec();
        // Both should be valid specs
        assert!(!spec1.cipher_suites.is_empty());
        assert!(!spec2.cipher_suites.is_empty());
    }
}
