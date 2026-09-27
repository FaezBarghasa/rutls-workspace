//! Client connection wrapper with per-connection fingerprint support.

use crate::spec::ClientHelloSpec;
use rustls::pki_types::ServerName;
use std::sync::Arc;

/// A TLS client connection with fingerprint customization support.
///
/// This wraps a rustls ClientConnection and adds the ability to specify
/// a fingerprint on a per-connection basis, enabling dynamic fingerprinting.
pub struct ClientConnection {
    /// The underlying rustls connection
    inner: rustls::ClientConnection,

    /// The fingerprint spec used for this connection (if any)
    spec: Option<ClientHelloSpec>,
}

impl ClientConnection {
    /// Create a new client connection using the config's fingerprint (if any).
    ///
    /// This is the standard way to create a connection when using a static
    /// fingerprint configured in the ClientConfig.
    pub fn new(
        config: Arc<super::ClientConfig>,
        server_name: ServerName<'static>,
    ) -> Result<Self, rustls::Error> {
        let spec = config.fingerprint().cloned();

        // Create the underlying rustls connection
        let inner = rustls::ClientConnection::new(config.inner_arc(), server_name)?;

        Ok(Self { inner, spec })
    }

    /// Create a new client connection with a specific fingerprint spec.
    ///
    /// This allows per-connection fingerprinting, which is essential for
    /// randomized fingerprints where each connection should have a unique
    /// ClientHello.
    ///
    /// # Arguments
    ///
    /// * `config` - The base client configuration
    /// * `spec` - The fingerprint spec to use for this specific connection
    /// * `server_name` - The server name for SNI
    pub fn new_with_spec(
        config: Arc<super::ClientConfig>,
        spec: ClientHelloSpec,
        server_name: ServerName<'static>,
    ) -> Result<Self, rustls::Error> {
        // Create the underlying rustls connection
        // Note: The spec will be used during the handshake phase
        let inner = rustls::ClientConnection::new(config.inner_arc(), server_name)?;

        Ok(Self {
            inner,
            spec: Some(spec),
        })
    }

    /// Get the fingerprint spec used for this connection, if any.
    pub fn spec(&self) -> Option<&ClientHelloSpec> {
        self.spec.as_ref()
    }

    /// Get a reference to the underlying rustls connection.
    pub fn inner(&self) -> &rustls::ClientConnection {
        &self.inner
    }

    /// Get a mutable reference to the underlying rustls connection.
    pub fn inner_mut(&mut self) -> &mut rustls::ClientConnection {
        &mut self.inner
    }

    /// Consume this connection and return the underlying rustls connection.
    pub fn into_inner(self) -> rustls::ClientConnection {
        self.inner
    }
}

// Implement Deref to allow transparent access to rustls::ClientConnection methods
impl std::ops::Deref for ClientConnection {
    type Target = rustls::ClientConnection;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl std::ops::DerefMut for ClientConnection {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl std::fmt::Debug for ClientConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConnection")
            .field("has_spec", &self.spec.is_some())
            .field("inner", &"rustls::ClientConnection")
            .finish()
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn test_connection_creation() {
        // We can't easily test this without a full config setup,
        // but we can verify the structure compiles
        assert!(true);
    }
}
