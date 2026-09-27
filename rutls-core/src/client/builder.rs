//! Configuration builder for fingerprint-aware TLS clients.

use super::config::ClientConfig;
use crate::spec::ClientHelloSpec;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::RootCertStore;
use std::sync::Arc;

/// Builder for creating ClientConfig with fingerprint support.
pub struct ConfigBuilder {
    provider: Option<Arc<CryptoProvider>>,
    root_store: Option<RootCertStore>,
    fingerprint: Option<ClientHelloSpec>,
    alpn_protocols: Vec<Vec<u8>>,
    enable_sni: bool,
    client_auth: Option<ClientAuth>,
    #[cfg(feature = "tls12")]
    enable_tls12: bool,
}

struct ClientAuth {
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl ConfigBuilder {
    /// Create a new builder with default settings
    pub fn new() -> Self {
        Self {
            provider: None,
            root_store: None,
            fingerprint: None,
            alpn_protocols: Vec::new(),
            enable_sni: true,
            client_auth: None,
            #[cfg(feature = "tls12")]
            enable_tls12: true,
        }
    }

    /// Create a builder with a specific crypto provider
    pub fn with_provider(provider: Arc<CryptoProvider>) -> Self {
        Self {
            provider: Some(provider),
            root_store: None,
            fingerprint: None,
            alpn_protocols: Vec::new(),
            enable_sni: true,
            client_auth: None,
            #[cfg(feature = "tls12")]
            enable_tls12: true,
        }
    }

    /// Set the fingerprint specification for ClientHello customization
    ///
    /// This is the key feature for TLS fingerprint evasion. The spec controls:
    /// - Cipher suite order
    /// - Extension order
    /// - GREASE value injection
    /// - And other ClientHello parameters
    pub fn with_fingerprint(mut self, spec: ClientHelloSpec) -> Self {
        self.fingerprint = Some(spec);
        self
    }

    /// Set root certificates for server verification
    pub fn with_root_certificates(mut self, roots: RootCertStore) -> Self {
        self.root_store = Some(roots);
        self
    }

    /// Set ALPN protocols
    pub fn with_alpn_protocols(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.alpn_protocols = protocols;
        self
    }

    /// Enable or disable SNI (Server Name Indication)
    pub fn with_sni(mut self, enable: bool) -> Self {
        self.enable_sni = enable;
        self
    }

    /// Set client authentication credentials
    pub fn with_client_auth(
        mut self,
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Self {
        self.client_auth = Some(ClientAuth { certs, key });
        self
    }

    /// Enable or disable TLS 1.2 support
    #[cfg(feature = "tls12")]
    pub fn with_tls12(mut self, enable: bool) -> Self {
        self.enable_tls12 = enable;
        self
    }

    /// Build the final ClientConfig
    pub fn build(self) -> Result<ClientConfig, ConfigError> {
        // Get or create crypto provider
        let provider = match self.provider {
            Some(p) => p,
            None => {
                // Try to get the default provider if one has been installed
                rustls::crypto::CryptoProvider::get_default()
                    .map(Arc::clone)
                    .ok_or(ConfigError::RustlsError(
                        "No crypto provider configured. Either call with_provider() or install a default provider.".into()
                    ))?
            }
        };

        // Build root store
        let root_store = self.root_store.ok_or(ConfigError::NoRootStore)?;

        // Build versions
        let mut versions = vec![&rustls::version::TLS13];

        #[cfg(feature = "tls12")]
        if self.enable_tls12 {
            versions.push(&rustls::version::TLS12);
        }

        // Build rustls config
        let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&versions)
            .map_err(|e| ConfigError::RustlsError(e.to_string()))?;

        let mut config = if let Some(auth) = self.client_auth {
            builder
                .with_root_certificates(root_store)
                .with_client_auth_cert(auth.certs, auth.key)
                .map_err(|e| ConfigError::RustlsError(e.to_string()))?
        } else {
            builder
                .with_root_certificates(root_store)
                .with_no_client_auth()
        };

        // Apply ALPN protocols (from fingerprint if available, otherwise from builder)
        if !self.alpn_protocols.is_empty() {
            config.alpn_protocols = self.alpn_protocols;
        } else if let Some(ref fp) = self.fingerprint {
            config.alpn_protocols = fp.alpn_protocols.clone();
        }

        // SNI setting
        config.enable_sni = self.enable_sni;

        Ok(ClientConfig {
            inner: Arc::new(config),
            fingerprint: self.fingerprint,
            crypto_provider: provider,
        })
    }
}

impl Default for ConfigBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Errors that can occur during configuration building
#[derive(Debug)]
pub enum ConfigError {
    /// No root certificate store was provided
    NoRootStore,
    /// An error occurred in rustls configuration
    RustlsError(String),
    /// The fingerprint specification is invalid
    InvalidFingerprint(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoRootStore => write!(f, "No root certificate store provided"),
            Self::RustlsError(e) => write!(f, "rustls configuration error: {}", e),
            Self::InvalidFingerprint(e) => write!(f, "Invalid fingerprint specification: {}", e),
        }
    }
}

impl std::error::Error for ConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_builder_creation() {
        let builder = ConfigBuilder::new();
        assert!(builder.fingerprint.is_none());
    }

    #[test]
    fn test_builder_with_fingerprint() {
        let spec = ClientHelloSpec::default();
        let builder = ConfigBuilder::new().with_fingerprint(spec);
        assert!(builder.fingerprint.is_some());
    }
}
