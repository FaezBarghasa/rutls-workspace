//! Client-side TLS configuration with fingerprint support.
//!
//! This module provides the client configuration structures that allow
//! fingerprint customization while maintaining compatibility with rustls.

mod builder;
mod config;
mod connection;
mod handshake;

pub use builder::{ConfigBuilder, ConfigError};
pub use config::ClientConfig;
pub use connection::ClientConnection;
