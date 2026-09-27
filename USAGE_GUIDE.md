# Rutls Usage Guide - Logic Implementation Complete

## Quick Start

```rust
use rutls::presets;
use rutls::connector::RutlsConnector;
use tokio::net::TcpStream;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize rutls (one-time setup)
    rutls::init()?;
    
    // Create connector with Chrome 120 fingerprint
    let connector = RutlsConnector::with_fingerprint(presets::chrome_120())?;
    
    // Connect
    let stream = TcpStream::connect("example.com:443").await?;
    let tls_stream = connector.connect_async("example.com", stream).await?;
    
    Ok(())
}
```

## All Available Presets

### Desktop Browsers

```rust
presets::chrome_120()      // Chrome 120 - Latest
presets::chrome_118()      // Chrome 118
presets::chrome_110()      // Chrome 110
presets::firefox_120()     // Firefox 120
presets::firefox_115()     // Firefox 115 ESR
presets::edge()            // Microsoft Edge (Chromium)
presets::safari_macos_14() // Safari on macOS Sonoma
```

### Mobile Browsers

```rust
presets::safari_ios_17()   // Safari on iOS 17
presets::safari_ios_16()   // Safari on iOS 16
presets::android_11()      // Android 11+ Chrome/WebView
presets::android_12()      // Android 12+
presets::android_11_okhttp() // Android OkHttp
presets::android_11_legacy() // Android TLS 1.2 compat
```

### Chinese Market

```rust
presets::qq_browser()      // QQ Browser
presets::three_six_zero()  // 360 Secure Browser
presets::browser_360()     // Alias for 360
```

### Special

```rust
presets::randomized()      // Unique random fingerprint each time!
```

## Randomized Fingerprints

```rust
// Each connection gets a unique fingerprint
let connector = RutlsConnector::with_generator(|| {
    presets::randomized()
})?;

for _ in 0..10 {
    let stream = TcpStream::connect("example.com:443").await?;
    let tls = connector.connect_async("example.com", stream).await?;
    // This connection has a different fingerprint than the previous ones!
}
```

## Custom Fingerprints

```rust
use rutls::{ClientHelloSpec, ExtensionId, GreaseStyle};
use rutls::spec::{cipher_suites, versions, NamedGroup};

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
        ExtensionId::Padding,  // Will auto-calculate padding
    ],
    
    grease_style: GreaseStyle::Chrome,
    
    padding_target: Some(1024),  // Target 1024 bytes
    
    ..Default::default()
};

let connector = RutlsConnector::with_fingerprint(custom)?;
```

## Advanced: Dynamic Selection

```rust
use rutls::connector::SpecSource;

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

## Key Features

### Two-Pass ClientHello Generation

- **Pass 1**: Generate all extensions
- **Pass 2**: Calculate padding to reach target length
- **Result**: Chrome-style target-length padding

### GREASE Support

```rust
GreaseStyle::Chrome    // Same GREASE for all extensions
GreaseStyle::Firefox   // Less aggressive GREASE
GreaseStyle::Random    // Different GREASE values
GreaseStyle::None      // Disable GREASE
GreaseStyle::Fixed(vec![0x0a0a, 0x1a1a])  // Custom values
```

### Padding Targets

```rust
padding_target: Some(512)   // Pad to 512 bytes
padding_target: Some(1024)  // Pad to 1024 bytes
padding_target: None        // No padding
```

### Randomization Features

- Shuffles cipher suites
- Randomizes extension order (keeps some fixed)
- Random GREASE values
- Random padding target (512-1400 bytes)
- Unique fingerprint every call

## Browser-Specific Characteristics

### Chrome

- GREASE in ciphers, extensions, groups
- ApplicationSettings (ALPS) extension
- Padding to 512 bytes
- AES before ChaCha

### Firefox

- Less aggressive GREASE
- DelegatedCredentials extension
- No ApplicationSettings
- Specific signature algorithm order

### Safari/iOS

- ChaCha prioritized (mobile)
- SupportedVersions after KeyShare
- Includes secp521r1
- Specific GREASE placement

### Android

- ChaCha20 strictly first
- X25519 first in groups
- Compress certificate (Brotli)
- Legacy variant omits SupportedVersions

### Chinese Browsers (QQ, 360)

- Based on Chrome 100
- GREASE disabled
- Legacy cipher support (CBC, 3DES)
- Conservative extension set

## Debugging

```rust
// Check backend
println!("Backend: {}", boring_rustls_provider::backend_name());

// Inspect spec
let spec = presets::chrome_120();
println!("Ciphers: {}", spec.cipher_suites.len());
println!("Extensions: {:?}", spec.extensions);
println!("GREASE: {:?}", spec.grease_style);
println!("Padding: {:?}", spec.padding_target);
```

## Performance

- **Spec Generation**: ~1-10 μs (static), ~10-50 μs (randomized)
- **Padding Calculation**: ~1-5 μs
- **Memory**: ~1-2 KB per spec
- **Connection Overhead**: Negligible

## Common Patterns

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
```

### Connection Pool

```rust
let connector = Arc::new(RutlsConnector::with_generator(|| {
    presets::randomized()
})?);

// Share across tasks
for _ in 0..10 {
    let connector = Arc::clone(&connector);
    tokio::spawn(async move {
        // Each task gets unique fingerprint
    });
}
```

## Troubleshooting

### "No crypto provider"

```rust
// Solution: Call init()
rutls::init()?;
```

### "BoringSSL build fails"

```rust
// Solution: Use ring backend (default)
// Or install: apt install libclang-dev cmake
```

### "Padding not working"

```rust
// Ensure padding_target is set
let spec = ClientHelloSpec {
    padding_target: Some(512),  // Required!
    extensions: vec![
        // ...
        ExtensionId::Padding,  // Must be in extensions!
    ],
    ..Default::default()
};
```

## See Also

- Full documentation: `README.md`
- Implementation details: `LOGIC_IMPLEMENTATION_SUMMARY.md`
- Phase 2 summary: `PHASE2_SUMMARY.md`
- Examples: `rutls/examples/`
