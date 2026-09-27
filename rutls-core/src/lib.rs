//! # rutls-core
//!
//! Core TLS engine with fingerprint evasion support.
//!
//! This crate provides the foundation for TLS fingerprint manipulation,
//! allowing custom ClientHello construction to evade TLS fingerprinting.
//!
//! ## Architecture
//!
//! - `spec`: Defines the `ClientHelloSpec` structure for fingerprint customization
//! - `grease`: GREASE (Generate Random Extensions And Sustain Extensibility) support
//! - `extensions`: TLS extension definitions and ordering
//! - `client`: Client-side TLS configuration with fingerprint support

pub mod client;
pub mod extensions;
pub mod grease;
pub mod spec;

// Re-exports
pub use client::{ClientConfig, ClientConnection, ConfigBuilder};
pub use spec::{ClientHelloSpec, ExtensionId, GreaseStyle};
