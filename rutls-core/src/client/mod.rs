//! Client-side TLS configuration with fingerprint support.
//!
//! This module provides the client configuration structures that allow
//! fingerprint customization while maintaining compatibility with rustls.

mod builder;
mod config;
mod handshake;

pub use builder::ConfigBuilder;
pub use config::ClientConfig;
