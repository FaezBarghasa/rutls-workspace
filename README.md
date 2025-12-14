# Rutls - TLS Client with Fingerprint Evasion

**Rutls** is a Rust port of the Go [uTLS](https://github.com/refraction-networking/utls) library, providing TLS fingerprint evasion capabilities. It allows your TLS client to mimic the fingerprint of popular browsers like Chrome, Firefox, Safari, and even generate randomized fingerprints to avoid detection by TLS fingerprinting systems.

## Features

- 🎭 **Comprehensive Browser Presets**: Chrome, Firefox, Safari/iOS, Edge, Android, QQ, 360 Browser
- 🎲 **Randomized Fingerprints**: Generate unique fingerprints for each connection
- 🔐 **BoringSSL Backend**: Uses Google's BoringSSL for cryptography, matching Chrome's behavior (optional)
- 🔧 **Custom Fingerprints**: Define your own ClientHello specifications
- ⚡ **Async Support**: Full async support with Tokio
- 🔀 **GREASE Support**: Automatic GREASE value injection for anti-ossification
- 🚀 **Dynamic Per-Connection Fingerprinting**: Change fingerprints without rebuilding config
- 🌐 **QUIC/HTTP3 Support**: HTTP/3 connections via quiche with single-BoringSSL linkage (optional)

## Architecture

The project consists of three crates in a Cargo Workspace:

- **`boring-rustls-provider`**: A `rustls::CryptoProvider` implementation using BoringSSL (with ring fallback)
- **`rutls-core`**: Core TLS engine with fingerprint manipulation capabilities
- **`rutls`**: High-level user API with presets and connectors

## Quick Start

### Static Fingerprint

```rust
use rutls::presets;
use rutls::connector::RutlsConnector;
use tokio::net::TcpStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create a connector with Chrome 120 fingerprint
    let connector = RutlsConnector::with_fingerprint(presets::chrome_120())?;
    
    // Connect to a server
    let stream = TcpStream::connect("example.com:443").await?;
    let mut tls_stream = connector.connect_async("example.com", stream).await?;
    
    // Send a request
    tls_stream.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").await?;
    
    let mut response = Vec::new();
    tls_stream.read_to_end(&mut response).await?;
    
    println!("{}", String::from_utf8_lossy(&response));
    Ok(())
}
```

### Randomized Fingerprints

```rust
use rutls::presets;
use rutls::connector::RutlsConnector;

// Create a connector that generates a new fingerprint for each connection
let connector = RutlsConnector::with_generator(|| {
    presets::randomized()
})?;

// Each connection will have a unique fingerprint
for _ in 0..10 {
    let stream = TcpStream::connect("example.com:443").await?;
    let tls_stream = connector.connect_async("example.com", stream).await?;
    // This connection has a different fingerprint than the previous ones
}
```

## Available Presets

| Preset | Browser | Description |
|--------|---------|-------------|
| `chrome_120()` | Chrome 120 | Latest Chrome fingerprint |
| `chrome_118()` | Chrome 118 | Chrome 118 fingerprint |
| `chrome_110()` | Chrome 110 | Chrome 110 fingerprint |
| `firefox_120()` | Firefox 120 | Latest Firefox fingerprint |
| `firefox_115()` | Firefox 115 ESR | Firefox ESR fingerprint |
| `safari_ios_17()` | Safari iOS 17 | Safari on iOS 17 |
| `safari_ios_16()` | Safari iOS 16 | Safari on iOS 16 |
| `safari_macos_14()` | Safari macOS 14 | Safari on macOS Sonoma |
| `edge()` | Microsoft Edge | Chromium-based Edge |
| `android_11()` | Android 11+ | Android Chrome/WebView |
| `android_12()` | Android 12+ | Android 12+ Chrome |
| `qq_browser()` | QQ Browser | Popular Chinese browser |
| `three_six_zero()` | 360 Browser | 360 Secure Browser |
| `randomized()` | Random | Unique random fingerprint |

## Custom Fingerprints

```rust
use rutls::{ClientHelloSpec, ExtensionId, GreaseStyle};
use rutls::spec::{cipher_suites, versions, NamedGroup};

let custom_spec = ClientHelloSpec {
    cipher_suites: vec![
        cipher_suites::TLS_AES_128_GCM_SHA256,
        cipher_suites::TLS_AES_256_GCM_SHA384,
        cipher_suites::TLS_CHACHA20_POLY1305_SHA256,
    ],
    extensions: vec![
        ExtensionId::ServerName,
        ExtensionId::SupportedVersions,
        ExtensionId::KeyShare,
        ExtensionId::SupportedGroups,
        ExtensionId::SignatureAlgorithms,
        ExtensionId::ApplicationLayerProtocolNegotiation,
    ],
    supported_groups: vec![
        NamedGroup::X25519,
        NamedGroup::Secp256r1,
    ],
    grease_style: GreaseStyle::Chrome,
    ..Default::default()
};

let connector = RutlsConnector::with_fingerprint(custom_spec)?;
```

## Dynamic Fingerprinting

Rutls supports per-connection fingerprinting, allowing you to change fingerprints without rebuilding the configuration:

```rust
use rutls::connector::{RutlsConnector, SpecSource};
use rutls::presets;

// Create a connector with a dynamic spec source
let connector = RutlsConnector::with_generator(|| {
    // This function is called for each new connection
    // You can implement any logic here to select or generate a fingerprint
    if rand::random() {
        presets::chrome_120()
    } else {
        presets::firefox_120()
    }
})?;
```

## Backend Selection

By default, rutls uses the `ring` crypto backend which works on most systems. To use BoringSSL (for closer Chrome compatibility), enable the `boring-backend` feature:

```toml
[dependencies]
boring-rustls-provider = { version = "0.1", default-features = false, features = ["boring-backend"] }
```

**Note**: The BoringSSL backend requires `libclang` for bindgen during compilation.

## System Requirements

- Rust 1.70 or later
- For BoringSSL backend:
  - CMake
  - C/C++ compiler
  - libclang
  - Go (for BoringSSL build)

## Examples

Run the examples to see rutls in action:

```bash
# Static Chrome fingerprint
cargo run --example impersonate_chrome

# Randomized fingerprints
cargo run --example randomized_fingerprints

# Android H3 fingerprint check (requires quic feature)
cargo run --example check_android_h3 --features quic
```

## QUIC/HTTP3 Support

Rutls supports QUIC/HTTP3 connections via the `quiche` library with enforced single-BoringSSL linkage:

```rust
use rutls::presets;
use rutls::quic::RutlsQuicClient;

// Enable the quic feature in Cargo.toml
// rutls = { version = "0.1", features = ["quic"] }

// Create QUIC client with Android fingerprint
let spec = presets::android_11_okhttp();
let scid = quiche::ConnectionId::from_ref(&[0xba; 16]);
let local = "127.0.0.1:0".parse()?;
let peer = "93.184.216.34:443".parse()?;

let client = RutlsQuicClient::new(
    spec,
    scid.into_owned(),
    local,
    peer,
    Some("example.com"),
)?;

// Access the underlying quiche connection
let conn = client.connection_mut();
// ... drive the QUIC state machine
```

**Key Features**:

- Single BoringSSL linkage (no symbol conflicts)
- Fingerprint-aware QUIC configuration
- Cipher suite mapping to OpenSSL format
- GREASE support in QUIC
- ALPN protocol configuration

**Enable QUIC**:

```toml
[dependencies]
rutls = { version = "0.1", features = ["quic"] }
```

## Testing

Run the test suite:

```bash
cargo test
```

All tests should pass with the ring backend. For BoringSSL backend testing, ensure you have the required dependencies installed.

## License

Licensed under Apache 2.0 OR ISC OR MIT (your choice).

## Acknowledgments

- [uTLS](https://github.com/refraction-networking/utls) - The Go library this project ports
- [rustls](https://github.com/rustls/rustls) - The TLS library this builds upon
- [boring](https://github.com/cloudflare/boring) - Rust BoringSSL bindings

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## Disclaimer

This library is intended for legitimate use cases such as:

- Testing web applications with different client fingerprints
- Research into TLS fingerprinting
- Privacy-enhancing technologies

Please use responsibly and in accordance with applicable laws and terms of service.
