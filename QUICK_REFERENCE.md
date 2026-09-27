# Rutls Quick Reference

## Installation

```toml
[dependencies]
rutls = "0.1"
tokio = { version = "1", features = ["full"] }
```

## Basic Usage

### Static Fingerprint

```rust
use rutls::presets;
use rutls::connector::RutlsConnector;

let connector = RutlsConnector::with_fingerprint(presets::chrome_120())?;
let tls_stream = connector.connect_async("example.com", tcp_stream).await?;
```

### Randomized Fingerprint

```rust
let connector = RutlsConnector::with_generator(|| presets::randomized())?;
// Each connection gets a unique fingerprint
```

### Custom Fingerprint

```rust
use rutls::ClientHelloSpec;

let spec = ClientHelloSpec {
    cipher_suites: vec![/* your ciphers */],
    extensions: vec![/* your extensions */],
    ..Default::default()
};
let connector = RutlsConnector::with_fingerprint(spec)?;
```

## Available Presets

### Desktop Browsers

- `chrome_120()`, `chrome_118()`, `chrome_110()`
- `firefox_120()`, `firefox_115()`
- `edge()`
- `safari_macos_14()`

### Mobile Browsers

- `safari_ios_17()`, `safari_ios_16()`
- `android_11()`, `android_12()`

### Chinese Market

- `qq_browser()`
- `three_six_zero()` (360 Browser)

### Special

- `randomized()` - Unique fingerprint each time

## Dynamic Fingerprinting

```rust
// Random selection
let connector = RutlsConnector::with_generator(|| {
    if rand::random() {
        presets::chrome_120()
    } else {
        presets::firefox_120()
    }
})?;

// Time-based
let connector = RutlsConnector::with_generator(|| {
    let hour = chrono::Local::now().hour();
    if hour < 12 {
        presets::chrome_120()
    } else {
        presets::firefox_120()
    }
})?;
```

## Preset Characteristics

| Preset | GREASE | ChaCha Priority | Legacy Ciphers | Notes |
|--------|--------|-----------------|----------------|-------|
| Chrome | Yes | No | No | Modern, clean |
| Firefox | Minimal | No | Some | Conservative |
| Safari | Yes | No | No | Apple-specific |
| Android | Yes | **Yes** | No | Mobile-optimized |
| Edge | Yes | No | No | Chrome-like |
| QQ | Random | No | **Yes** | Chinese market |
| 360 | Random | No | **Yes** | Includes 3DES |
| Randomized | Random | Random | Random | Maximum variety |

## Extension Order

### Chrome-like (Chrome, Edge, Android)

1. GREASE
2. ServerName
3. ExtendedMasterSecret
4. RenegotiationInfo
5. SupportedGroups
6. ...
7. ApplicationSettings (ALPS)
8. Padding

### Firefox-like

1. ServerName (no leading GREASE)
2. ExtendedMasterSecret
3. RenegotiationInfo
4. ...
5. DelegatedCredentials
6. Padding

### Safari-like

1. GREASE
2. ServerName
3. ExtendedMasterSecret
4. SupportedGroups (no RenegotiationInfo early)
5. ...

## Cipher Suite Priority

### Chrome/Edge

1. TLS_AES_128_GCM_SHA256
2. TLS_AES_256_GCM_SHA384
3. TLS_CHACHA20_POLY1305_SHA256

### Android

1. TLS_AES_128_GCM_SHA256
2. TLS_AES_256_GCM_SHA384
3. TLS_CHACHA20_POLY1305_SHA256
4. **TLS_ECDHE_*_CHACHA20** (before AES for TLS 1.2)

### Firefox

1. TLS_AES_128_GCM_SHA256
2. TLS_CHACHA20_POLY1305_SHA256
3. TLS_AES_256_GCM_SHA384

## GREASE Styles

```rust
use rutls::GreaseStyle;

// Chrome-style: same GREASE value for all extensions
GreaseStyle::Chrome

// Random: different GREASE values
GreaseStyle::Random

// Firefox: less aggressive GREASE
GreaseStyle::Firefox

// None: no GREASE
GreaseStyle::None

// Fixed values
GreaseStyle::Fixed(vec![0x0a0a, 0x1a1a, 0x2a2a])
```

## Supported Groups

### All Modern Browsers

- X25519 (preferred)
- secp256r1 (P-256)
- secp384r1 (P-384)

### QQ Browser (additional)

- secp521r1 (P-521)

## Tips

1. **For maximum evasion**: Use `randomized()` with a generator
2. **For specific browser mimicry**: Use the exact preset (e.g., `chrome_120()`)
3. **For mobile apps**: Use `android_11()` or `safari_ios_17()`
4. **For Chinese market**: Use `qq_browser()` or `three_six_zero()`
5. **For testing**: Use static presets for reproducibility

## Common Patterns

### Connection Pool with Rotation

```rust
let presets = vec![
    presets::chrome_120,
    presets::firefox_120,
    presets::safari_ios_17,
];

let connector = RutlsConnector::with_generator(move || {
    let idx = rand::random::<usize>() % presets.len();
    presets[idx]()
})?;
```

### User-Agent Matching

```rust
fn get_fingerprint_for_ua(user_agent: &str) -> ClientHelloSpec {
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

## Debugging

```rust
// Print spec details
let spec = presets::chrome_120();
println!("Ciphers: {}", spec.cipher_suites.len());
println!("Extensions: {:?}", spec.extensions);
println!("GREASE: {:?}", spec.grease_style);

// Check backend
println!("Backend: {}", boring_rustls_provider::backend_name());
```

## Performance

- Spec generation: ~1-10 μs (static), ~10-50 μs (randomized)
- Connection overhead: Negligible
- Memory: ~1-2 KB per spec

## Limitations

1. Spec is generated but not yet fully applied to ClientHello (requires deeper rustls integration)
2. BoringSSL backend requires libclang for compilation
3. Some advanced extensions (ECH, QUIC) not yet implemented

## See Also

- Full documentation: `README.md`
- Implementation details: `PHASE2_SUMMARY.md`
- Examples: `rutls/examples/`
