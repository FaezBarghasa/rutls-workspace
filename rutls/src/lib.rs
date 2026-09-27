//! # rutls - TLS Client with Fingerprint Evasion
//!
//! `rutls` is a Rust port of the Go uTLS library, providing TLS fingerprint evasion
//! capabilities. It allows your TLS client to mimic the fingerprint of popular browsers
//! like Chrome, Firefox, and Safari to avoid detection by TLS fingerprinting systems.
//!
//! ## Quick Start
//!
//! ```rust,ignore
//! use rutls::prelude::*;
//! use rutls::presets::chrome_120;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // Create a connector with Chrome 120 fingerprint
//!     let connector = RutlsConnector::with_fingerprint(chrome_120())?;
//!     
//!     // Connect to a server
//!     let stream = TcpStream::connect("example.com:443").await?;
//!     let tls_stream = connector.connect("example.com", stream).await?;
//!     
//!     // Use the TLS stream...
//!     Ok(())
//! }
//! ```
//!
//! ## Features
//!
//! - **Fingerprint Presets**: Ready-to-use fingerprints for Chrome, Firefox, Safari/iOS
//! - **Custom Fingerprints**: Define your own ClientHello specifications
//! - **BoringSSL Backend**: Uses BoringSSL for cryptography, matching Chrome's behavior
//! - **Async/Await**: Full async support with Tokio
//!
//! ## Architecture
//!
//! - `boring-rustls-provider`: BoringSSL-backed crypto for rustls
//! - `rutls-core`: Core TLS engine with fingerprint manipulation
//! - `rutls`: High-level API with presets and connectors

pub mod connector;
pub mod presets;
pub mod spec;

#[cfg(feature = "quic")]
pub mod quic;

// Re-exports from rutls-core
pub use rutls_core::{
    ClientConfig, ClientConnection, ClientHelloSpec, ConfigBuilder, ExtensionId, GreaseStyle,
};

// Re-export spec types for convenience
pub use rutls_core::spec::NamedGroup;

// Re-export crypto provider
pub use boring_rustls_provider::provider as boring_provider;

// Re-export connector types
pub use connector::SpecSource;

/// Prelude module for convenient imports
pub mod prelude {
    pub use crate::connector::RutlsConnector;
    pub use crate::presets;
    pub use crate::spec::*;
    pub use crate::{ClientConfig, ClientHelloSpec, ConfigBuilder, ExtensionId, GreaseStyle};

    #[cfg(feature = "tokio")]
    pub use tokio::net::TcpStream;
}

/// Get the default BoringSSL-based crypto provider
pub fn default_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    boring_rustls_provider::provider()
}

/// Install the BoringSSL provider as the default for the process
pub fn install_default_provider() -> Result<(), std::sync::Arc<rustls::crypto::CryptoProvider>> {
    let provider = boring_rustls_provider::provider();
    // Unwrap Arc since install_default takes ownership
    match std::sync::Arc::try_unwrap(provider) {
        Ok(p) => rustls::crypto::CryptoProvider::install_default(p),
        Err(arc) => Err(arc),
    }
}

/// Initialize rutls with default settings.
///
/// This automatically registers the BoringSSL provider as the default
/// process-wide crypto provider, so users don't have to think about it.
///
/// Call this once at the start of your application:
///
/// ```rust,ignore
/// fn main() {
///     rutls::init();
///     // ... rest of your application
/// }
/// ```
///
/// Returns `Ok(())` if successful, or an error if a provider is already installed.
pub fn init() -> Result<(), Box<dyn std::error::Error>> {
    match install_default_provider() {
        Ok(()) => {
            log::info!(
                "Rutls initialized with {} backend",
                boring_rustls_provider::backend_name()
            );
            Ok(())
        }
        Err(_) => {
            // Provider already installed - this is fine
            log::debug!("Crypto provider already installed, skipping rutls init");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_provider() {
        let provider = default_provider();
        assert!(!provider.cipher_suites.is_empty());
    }
}
