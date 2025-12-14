//! Example: Impersonate Chrome 120 using rutls
//!
//! This example demonstrates how to create a TLS connection that mimics
//! Chrome 120's TLS fingerprint for fingerprint evasion.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

// Use the rutls presets and connector
use rutls::connector::RutlsConnector;
use rutls::presets;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Create a connector with Chrome 120 fingerprint
    println!("Creating connector with Chrome 120 fingerprint...");
    let connector = RutlsConnector::with_fingerprint(presets::chrome_120())?;

    println!("Backend: {}", boring_rustls_provider::backend_name());

    // 2. Connect to google.com:443 using the custom configuration.
    let domain = "google.com";
    let stream = TcpStream::connect(format!("{}:443", domain)).await?;

    println!("Establishing TLS connection to {}...", domain);
    let mut tls_stream = connector.connect_async(domain, stream).await?;
    println!("TLS connection established.");

    // 3. Send a simple HTTP GET request and print the response status.
    println!("Sending HTTP GET request...");
    let request = "GET / HTTP/1.1\r\nHost: google.com\r\nConnection: close\r\nAccept: */*\r\n\r\n";
    tls_stream.write_all(request.as_bytes()).await?;

    let mut response = Vec::new();
    tls_stream.read_to_end(&mut response).await?;

    let response_str = String::from_utf8_lossy(&response);
    if let Some(status_line) = response_str.lines().next() {
        println!("\nResponse Status: {}", status_line);
    } else {
        println!("\nCould not parse HTTP response.");
    }

    // Print some fingerprint info
    if let Some(source) = connector.spec_source() {
        let spec = source.get_spec();
        println!("\nFingerprint info:");
        println!("  Cipher suites: {} ciphers", spec.cipher_suites.len());
        println!("  Extensions: {} extensions", spec.extensions.len());
        println!(
            "  ALPN: {:?}",
            spec.alpn_protocols
                .iter()
                .map(|p| String::from_utf8_lossy(p).to_string())
                .collect::<Vec<_>>()
        );
    }

    Ok(())
}
