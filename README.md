# Rutls - TLS Client with Fingerprint Evasion

**Rutls** is a Rust port of the Go [uTLS](https://github.com/refraction-networking/utls) library, providing TLS fingerprint evasion capabilities. It allows your TLS client to mimic the fingerprint of popular browsers like Chrome, Firefox, and Safari to avoid detection by TLS fingerprinting systems.

## Features

- 🎭 **Browser Fingerprint Presets**: Ready-to-use fingerprints for Chrome 110-120, Firefox 115-120, and Safari/iOS 16-17
- 🔐 **BoringSSL Backend**: Uses Google's BoringSSL for cryptography, matching Chrome's behavior (optional)
- 🔧 **Custom Fingerprints**: Define your own ClientHello specifications
- ⚡ **Async Support**: Full async support with Tokio
- 🔀 **GREASE Support**: Automatic GREASE value injection for anti-ossification

## Architecture

The project consists of three crates in a Cargo Workspace:

- **`boring-rustls-provider`**: A `rustls::CryptoProvider` implementation using BoringSSL (with ring fallback)
- **`rutls-core`**: Core TLS engine with fingerprint manipulation capabilities
- **`rutls`**: High-level user API with presets and connectors

## Quick Start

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

## Available Presets

| Preset | Browser |
|--------|---------|
| `chrome_120()` | Chrome 120 |
| `chrome_118()` | Chrome 118 |
| `chrome_110()` | Chrome 110 |
| `firefox_120()` | Firefox 120 |
| `firefox_115()` | Firefox 115 ESR |
| `safari_ios_17()` | Safari on iOS 17 |
| `safari_ios_16()` | Safari on iOS 16 |

## Custom Fingerprints

```rust
use rutls::{ClientHelloSpec, ExtensionId, GreaseStyle};
use rutls::spec::{cipher_suites, versions};

let custom_spec = ClientHelloSpec {
    cipher_suites: vec![
        cipher_suites::TLS_AES_128_GCM_SHA256,
        cipher_suites::TLS_AES_256_GCM_SHA384,
        // ... more ciphers
    ],
    extensions: vec![
        ExtensionId::ServerName,
        ExtensionId::SupportedVersions,
        ExtensionId::KeyShare,
        // ... more extensions in desired order
    ],
    grease_style: GreaseStyle::Chrome,
    ..Default::default()
};

let connector = RutlsConnector::with_fingerprint(custom_spec)?;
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

## License

Licensed under Apache 2.0 OR ISC OR MIT (your choice).

## Acknowledgments

- [uTLS](https://github.com/refraction-networking/utls) - The Go library this project ports
- [rustls](https://github.com/rustls/rustls) - The TLS library this builds upon
- [boring](https://github.com/cloudflare/boring) - Rust BoringSSL bindings
