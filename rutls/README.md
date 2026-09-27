# Rutls - TLS Fingerprint Evasion for Rust

[![Crates.io](https://img.shields.io/crates/v/rutls.svg)](https://crates.io/crates/rutls)
[![Documentation](https://docs.rs/rutls/badge.svg)](https://docs.rs/rutls)
[![License](https://img.shields.io/badge/license-Apache%202.0%20OR%20ISC%20OR%20MIT-blue.svg)](LICENSE)

**Rutls** is a Rust port of the Go [uTLS](https://github.com/refraction-networking/utls) library, providing TLS fingerprint evasion capabilities. It allows your TLS client to mimic the fingerprint of popular browsers, evading detection by TLS fingerprinting systems.

## Quick Start

```rust
use rutls::presets;
use rutls::connector::RutlsConnector;
use tokio::net::TcpStream;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    rutls::init()?;  // Initialize once at startup
    
    let connector = RutlsConnector::with_fingerprint(presets::chrome_120())?;
    let stream = TcpStream::connect("example.com:443").await?;
    let tls_stream = connector.connect_async("example.com", stream).await?;
    
    // Use tls_stream like any other TLS connection
    Ok(())
}
```

## Features

- 🎭 **Browser Impersonation**: Mimic Chrome, Firefox, Safari, Edge, Android, and more
- 🎲 **Randomized Fingerprints**: Generate unique fingerprints for each connection
- 🔐 **BoringSSL Backend**: Uses Google's BoringSSL for cryptography (optional, defaults to ring)
- 🚀 **Zero-Cost Abstraction**: Per-connection fingerprinting with no overhead
- ⚡ **Async/Await**: Full async support with Tokio
- 🌐 **QUIC/HTTP3**: Optional HTTP/3 support via quiche
- 🔀 **GREASE Support**: Automatic GREASE value injection
- 📦 **Secure Defaults**: Works out-of-the-box with Mozilla root certificates

## The "Generator" Pattern

Rutls introduces a unique **Generator Pattern** for zero-cost per-connection randomization:

```rust
use rutls::connector::RutlsConnector;
use rutls::presets;

// Create a connector with a generator function
let connector = RutlsConnector::with_generator(|| {
    presets::randomized()  // Called for each connection
})?;

// Each connection gets a unique fingerprint
for _ in 0..100 {
    let stream = TcpStream::connect("example.com:443").await?;
    let tls = connector.connect_async("example.com", stream).await?;
    // This connection has a different fingerprint than all others!
}
```

**Why Generators?**

- **Zero Overhead**: No locks, no mutexes, no runtime cost
- **Thread-Safe**: `Send + Sync` by design
- **Flexible**: Implement any selection logic (random, round-robin, time-based, etc.)
- **Unique**: Each connection can have a completely different fingerprint

## Browser Impersonation Matrix

| Browser | Preset Function | Key Characteristics |
|---------|----------------|---------------------|
| **Chrome 120** | `chrome_120()` | Latest Chrome, GREASE, ALPS |
| **Chrome 118** | `chrome_118()` | Chrome 118 |
| **Chrome 110** | `chrome_110()` | Chrome 110 |
| **Firefox 120** | `firefox_120()` | Latest Firefox, less GREASE |
| **Firefox 115** | `firefox_115()` | Firefox ESR |
| **Safari iOS 17** | `safari_ios_17()` | Safari on iOS 17 |
| **Safari iOS 16** | `safari_ios_16()` | Safari on iOS 16 |
| **Safari macOS 14** | `safari_macos_14()` | Safari on macOS Sonoma |
| **Microsoft Edge** | `edge()` | Chromium-based Edge |
| **Android 11+** | `android_11()` | Android Chrome/WebView |
| **Android 12+** | `android_12()` | Android 12+ |
| **QQ Browser** | `qq_browser()` | Popular Chinese browser |
| **360 Browser** | `three_six_zero()` | 360 Secure Browser |
| **Randomized** | `randomized()` | Unique random fingerprint |

### Preset Characteristics

- **Chrome/Edge**: GREASE enabled, ApplicationSettings (ALPS), AES before ChaCha
- **Firefox**: Less aggressive GREASE, DelegatedCredentials extension
- **Safari/iOS**: ChaCha prioritized (mobile), secp521r1 support
- **Android**: ChaCha strictly first, X25519 first in groups
- **Chinese Browsers**: GREASE disabled, legacy cipher support

## QUIC/HTTP3 Support

Rutls supports QUIC/HTTP3 connections via the `quiche` library with **enforced single-BoringSSL linkage** (no symbol conflicts):

```rust
use rutls::presets;
use rutls::quic::RutlsQuicClient;

// Enable in Cargo.toml: rutls = { version = "0.1", features = ["quic"] }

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

**QUIC Features**:

- Single BoringSSL linkage (no duplication)
- Fingerprint-aware configuration
- Cipher suite mapping to OpenSSL format
- GREASE support in QUIC
- ALPN protocol configuration

## Custom Fingerprints

```rust
use rutls::{ClientHelloSpec, ExtensionId, GreaseStyle, NamedGroup};
use rutls::spec::{cipher_suites, versions};

let custom = ClientHelloSpec {
    tls_vers_max: versions::TLS12,
    
    cipher_suites: vec![
        0x6A6A, // GREASE
        cipher_suites::TLS_AES_128_GCM_SHA256,
        cipher_suites::TLS_CHACHA20_POLY1305_SHA256,
    ],
    
    extensions: vec![
        ExtensionId::Grease,
        ExtensionId::ServerName,
        ExtensionId::SupportedGroups,
        ExtensionId::KeyShare,
        ExtensionId::SupportedVersions,
        ExtensionId::Padding,
    ],
    
    grease_style: GreaseStyle::Chrome,
    padding_target: Some(512),  // Target 512 bytes
    
    ..Default::default()
};

let connector = RutlsConnector::with_fingerprint(custom)?;
```

## Advanced Usage

### Dynamic Fingerprint Selection

```rust
use rutls::connector::RutlsConnector;
use rutls::presets;

// Rotate between browsers
let browsers = vec![
    presets::chrome_120,
    presets::firefox_120,
    presets::safari_ios_17,
];

let connector = RutlsConnector::with_generator(move || {
    let idx = rand::random::<usize>() % browsers.len();
    browsers[idx]()
})?;
```

### Match User-Agent

```rust
fn get_fingerprint(user_agent: &str) -> ClientHelloSpec {
    if user_agent.contains("Chrome") {
        presets::chrome_120()
    } else if user_agent.contains("Firefox") {
        presets::firefox_120()
    } else if user_agent.contains("Safari") {
        presets::safari_ios_17()
    } else {
        presets::randomized()
    }
}

let connector = RutlsConnector::with_generator(move || {
    get_fingerprint(&my_user_agent)
})?;
```

## Architecture

Rutls consists of three crates in a Cargo Workspace:

```
rutls-workspace/
├── boring-rustls-provider/  # BoringSSL crypto provider
├── rutls-core/              # Core TLS engine with fingerprinting
└── rutls/                   # High-level API and presets
```

### Split-Brain Design

- **TCP/TLS**: Uses `rustls` with custom ClientHello generation
- **QUIC/HTTP3**: Uses `quiche` with fingerprint translation
- **Single BoringSSL**: Both paths share the same BoringSSL instance

## Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
rutls = "0.1"
tokio = { version = "1", features = ["full"] }

# Optional: Enable QUIC/HTTP3 support
# rutls = { version = "0.1", features = ["quic"] }
```

## System Requirements

- Rust 1.70 or later
- For BoringSSL backend (optional):
  - CMake
  - C/C++ compiler
  - libclang
  - Go (for BoringSSL build)

By default, rutls uses the `ring` crypto backend which works on most systems without additional dependencies.

## Examples

```bash
# Static Chrome fingerprint
cargo run --example impersonate_chrome

# Randomized fingerprints
cargo run --example randomized_fingerprints

# Android H3 fingerprint check (requires quic feature)
cargo run --example check_android_h3 --features quic
```

## Testing

```bash
cargo test --workspace
cargo test --workspace --all-features
```

## Performance

- **Spec Generation**: ~1-10 μs (static), ~10-50 μs (randomized)
- **Padding Calculation**: ~1-5 μs
- **Connection Overhead**: Negligible
- **Memory**: ~1-2 KB per spec

## Security Considerations

- **No Unsafe Code**: All public APIs are safe Rust
- **Thread-Safe**: All types are `Send + Sync`
- **Secure Defaults**: Mozilla root certificates included
- **Constant-Time**: BoringSSL provides constant-time operations

## Limitations

1. **ClientHello Only**: Fingerprinting applies to ClientHello; server responses are standard
2. **QUIC Constraints**: quiche doesn't support full extension reordering
3. **No ECH**: Encrypted ClientHello not yet implemented
4. **Experimental**: This is a research/testing tool, not for production use

## Use Cases

- Testing web applications with different client fingerprints
- Research into TLS fingerprinting techniques
- Privacy-enhancing technologies
- Bypassing overly aggressive fingerprint-based blocking

## License

Licensed under Apache 2.0 OR ISC OR MIT (your choice).

## Acknowledgments

- [uTLS](https://github.com/refraction-networking/utls) - The Go library this ports
- [rustls](https://github.com/rustls/rustls) - The TLS library we build upon
- [boring](https://github.com/cloudflare/boring) - Rust BoringSSL bindings
- [quiche](https://github.com/cloudflare/quiche) - QUIC implementation

## Contributing

Contributions welcome! Please feel free to submit a Pull Request.

## Disclaimer

This library is intended for **legitimate use cases only**:

- Testing and security research
- Privacy enhancement
- Educational purposes

**Do not use** for:

- Bypassing security measures
- Unauthorized access
- Violating terms of service

Use responsibly and in accordance with applicable laws.
