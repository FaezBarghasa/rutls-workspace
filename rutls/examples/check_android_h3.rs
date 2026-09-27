//! Check Android H3 fingerprint configuration.
//!
//! This example verifies that the Android OkHttp preset correctly
//! configures QUIC/HTTP3 connections with proper ALPN and cipher settings.

#[cfg(feature = "quic")]
use rutls::presets;
#[cfg(feature = "quic")]
use rutls::quic::{spec_to_quiche_config, RutlsQuicClient};
#[cfg(feature = "quic")]
use std::net::SocketAddr;

#[cfg(feature = "quic")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== Android H3 Fingerprint Check ===\n");

    // Get the Android 11 OkHttp preset
    let spec = presets::android_11_okhttp();

    println!("Android 11 OkHttp Fingerprint:");
    println!("  Cipher suites: {}", spec.cipher_suites.len());
    println!("  Extensions: {}", spec.extensions.len());
    println!(
        "  ALPN protocols: {:?}",
        spec.alpn_protocols
            .iter()
            .map(|p| String::from_utf8_lossy(p).to_string())
            .collect::<Vec<_>>()
    );
    println!("  GREASE style: {:?}", spec.grease_style);
    println!("  Padding target: {:?}", spec.padding_target);
    println!();

    // Verify ALPN is present
    if !spec
        .extensions
        .contains(&rutls_core::ExtensionId::ApplicationLayerProtocolNegotiation)
    {
        eprintln!("ERROR: ALPN extension missing from Android preset!");
        return Err("ALPN extension missing".into());
    }
    println!("✓ ALPN extension present in spec");

    // Verify ALPN protocols are set
    if spec.alpn_protocols.is_empty() {
        eprintln!("ERROR: ALPN protocols not configured!");
        return Err("ALPN protocols missing".into());
    }
    println!(
        "✓ ALPN protocols configured: {:?}",
        spec.alpn_protocols
            .iter()
            .map(|p| String::from_utf8_lossy(p).to_string())
            .collect::<Vec<_>>()
    );

    // Verify ChaCha20 is prioritized
    let first_real_cipher = spec
        .cipher_suites
        .iter()
        .skip(1) // Skip GREASE
        .next()
        .unwrap();

    if *first_real_cipher != rutls::spec::cipher_suites::TLS_CHACHA20_POLY1305_SHA256 {
        eprintln!("ERROR: ChaCha20 not prioritized!");
        return Err("ChaCha20 not first".into());
    }
    println!("✓ ChaCha20-Poly1305 prioritized (mobile optimization)");
    println!();

    // Translate to quiche config
    println!("Translating to quiche configuration...");
    let config = spec_to_quiche_config(&spec)?;
    println!("✓ quiche::Config created successfully");
    println!();

    // Create a mock QUIC client
    println!("Creating QUIC client...");
    let scid = quiche::ConnectionId::from_ref(&[0xba; 16]);
    let local_addr: SocketAddr = "127.0.0.1:0".parse()?;
    let peer_addr: SocketAddr = "93.184.216.34:443".parse()?; // example.com

    let client = RutlsQuicClient::new(
        spec.clone(),
        scid.into_owned(),
        local_addr,
        peer_addr,
        Some("example.com"),
    )?;

    println!("✓ RutlsQuicClient created successfully");
    println!("  Is established: {}", client.is_established());
    println!("  Is closed: {}", client.is_closed());
    println!("  Has spec: {}", client.spec().is_some());
    println!();

    // Verify the spec is preserved
    if let Some(client_spec) = client.spec() {
        println!("✓ Fingerprint spec preserved in client");
        println!("  Cipher suites: {}", client_spec.cipher_suites.len());
        println!(
            "  ALPN protocols: {:?}",
            client_spec
                .alpn_protocols
                .iter()
                .map(|p| String::from_utf8_lossy(p).to_string())
                .collect::<Vec<_>>()
        );
    }
    println!();

    println!("=== All Checks Passed ===");
    println!("\nNOTE: This example only verifies configuration.");
    println!("To actually establish a QUIC connection, you would need to:");
    println!("  1. Create a UDP socket");
    println!("  2. Drive the quiche state machine with recv()/send()");
    println!("  3. Handle packet I/O in an event loop");
    println!("\nSee quiche documentation for full connection examples.");

    Ok(())
}

#[cfg(not(feature = "quic"))]
fn main() {
    eprintln!("ERROR: This example requires the 'quic' feature.");
    eprintln!("Run with: cargo run --example check_android_h3 --features quic");
    std::process::exit(1);
}
