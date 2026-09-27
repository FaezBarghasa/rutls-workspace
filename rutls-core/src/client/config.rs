//! Client configuration with fingerprint support.

use crate::spec::ClientHelloSpec;
use rustls::crypto::CryptoProvider;
use std::sync::Arc;

/// Client TLS configuration with fingerprint customization support.
///
/// This wraps a standard rustls ClientConfig and adds fingerprint
/// specification capabilities for TLS fingerprint evasion.
#[derive(Clone)]
pub struct ClientConfig {
    /// The underlying rustls ClientConfig
    pub(crate) inner: Arc<rustls::ClientConfig>,

    /// Optional fingerprint specification
    /// When set, the ClientHello will be modified to match this fingerprint
    pub(crate) fingerprint: Option<ClientHelloSpec>,

    /// The crypto provider being used
    pub(crate) crypto_provider: Arc<CryptoProvider>,
}

impl ClientConfig {
    /// Create a new client configuration builder
    pub fn builder() -> super::ConfigBuilder {
        super::ConfigBuilder::new()
    }

    /// Create a builder with a specific crypto provider
    pub fn builder_with_provider(provider: Arc<CryptoProvider>) -> super::ConfigBuilder {
        super::ConfigBuilder::with_provider(provider)
    }

    /// Get the fingerprint specification, if set
    pub fn fingerprint(&self) -> Option<&ClientHelloSpec> {
        self.fingerprint.as_ref()
    }

    /// Check if fingerprint mode is enabled
    pub fn has_fingerprint(&self) -> bool {
        self.fingerprint.is_some()
    }

    /// Get a reference to the underlying rustls ClientConfig
    pub fn inner(&self) -> &rustls::ClientConfig {
        &self.inner
    }

    /// Get a clone of the Arc<rustls::ClientConfig>
    pub fn inner_arc(&self) -> Arc<rustls::ClientConfig> {
        Arc::clone(&self.inner)
    }

    /// Get the crypto provider
    pub fn crypto_provider(&self) -> &Arc<CryptoProvider> {
        &self.crypto_provider
    }
}

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("has_fingerprint", &self.fingerprint.is_some())
            .finish_non_exhaustive()
    }
}

impl AsRef<rustls::ClientConfig> for ClientConfig {
    fn as_ref(&self) -> &rustls::ClientConfig {
        &self.inner
    }
}
