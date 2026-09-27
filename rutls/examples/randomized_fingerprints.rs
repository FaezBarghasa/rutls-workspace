//! Example: Randomized TLS fingerprints
//!
//! This example demonstrates how to use dynamic fingerprint generation
//! where each connection gets a unique, randomized ClientHello.

use rutls::connector::RutlsConnector;
use rutls::presets;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== Randomized TLS Fingerprinting Demo ===\n");

    // Create a connector with a randomized fingerprint generator
    // Each connection will get a unique fingerprint
    println!("Creating connector with randomized fingerprint generator...");
    let connector = RutlsConnector::with_generator(|| {
        println!("  [Generator] Creating new randomized fingerprint");
        presets::randomized()
    })?;

    println!("Backend: {}\n", boring_rustls_provider::backend_name());

    // Make multiple connections to demonstrate different fingerprints
    for i in 1..=3 {
        println!("Connection #{}", i);
        println!("  Connecting to example.com:443...");

        match TcpStream::connect("example.com:443").await {
            Ok(stream) => {
                match connector.connect_async("example.com", stream).await {
                    Ok(mut tls_stream) => {
                        println!("  TLS handshake successful!");

                        // Send a simple HTTP request
                        let request =
                            "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
                        tls_stream.write_all(request.as_bytes()).await?;

                        let mut response = vec![0u8; 1024];
                        let n = tls_stream.read(&mut response).await?;

                        if n > 0 {
                            let response_str = String::from_utf8_lossy(&response[..n]);
                            if let Some(status_line) = response_str.lines().next() {
                                println!("  Response: {}", status_line);
                            }
                        }
                    }
                    Err(e) => {
                        println!("  TLS error: {}", e);
                    }
                }
            }
            Err(e) => {
                println!("  TCP connection failed: {}", e);
            }
        }

        println!();
    }

    println!("=== Demo Complete ===");
    println!("\nNote: Each connection above used a different randomized fingerprint.");
    println!("This helps evade fingerprint-based blocking and tracking.");

    Ok(())
}
