# Rutls

A TLS client library with fingerprint evasion support - Rust port of uTLS.

## Overview

Rutls enables your TLS client to mimic the TLS fingerprint of popular browsers like Chrome, Firefox, and Safari. This is useful for:

- Bypassing TLS fingerprinting-based blocking
- Testing web applications with different client fingerprints
- Research into TLS fingerprinting

## Quick Start

```rust
use rutls::presets;
use rutls::connector::RutlsConnector;

// Create a connector with Chrome 120 fingerprint
let connector = RutlsConnector::with_fingerprint(presets::chrome_120())?;

// Connect to a server
let tls_stream = connector.connect_async("example.com", tcp_stream).await?;
```

## Presets

- `chrome_120()`, `chrome_118()`, `chrome_110()` - Chrome fingerprints
- `firefox_120()`, `firefox_115()` - Firefox fingerprints  
- `safari_ios_17()`, `safari_ios_16()` - Safari/iOS fingerprints

## Features

- `tokio` (default) - Async support with Tokio
- `chrome` - Chrome preset support
- `firefox` - Firefox preset support
- `ios` - iOS/Safari preset support

## License

Apache 2.0 OR ISC OR MIT
